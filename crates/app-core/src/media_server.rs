//! Authenticated loopback-only HTTP/1.1 Range server for encrypted cached
//! video and voice-note playback (spec/vault.md §4.3).
//!
//! - Binds strictly to `127.0.0.1:0` (OS-assigned ephemeral port).
//! - Gates every request on a per-session 256-bit random lowercase hex path
//!   token checked in constant time, a strict `Host: 127.0.0.1:<port>` header
//!   check, and a strict 64-lowercase-hex scoped cache digest.
//! - Streams decrypted chunks on the fly via `node::vault::media` (and decodes
//!   Ogg/Opus voice notes to WAV in RAM for `.wav` requests) without writing
//!   plaintext to disk.
//! - Always sends `Cache-Control: no-store, no-cache`.
//! - Never logs the session token or full URL.
//! - Aborts all active connections, closes the listener (within one accept
//!   poll interval), and waits for all worker threads to exit on
//!   [`MediaStreamServer::shutdown`] (Cold Lock) so the session token and
//!   cached WAV buffer are zeroized before it returns.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read as _, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, ensure};
use data_encoding::HEXLOWER;
use node::vault::media;
use rand::RngCore as _;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::media::MediaCache;

const MAX_HEADER_BYTES: usize = 8 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(50);
const MAX_CONCURRENT_STREAMS: usize = 8;

#[derive(Default)]
struct ConnTracker {
    active: HashMap<u64, TcpStream>,
    workers: usize,
}

struct CachedWav {
    digest: [u8; 32],
    bytes: Arc<Zeroizing<Vec<u8>>>,
}

struct ServerState {
    cache: Arc<MediaCache>,
    token_hex: RwLock<Option<Zeroizing<String>>>,
    wav_cache: Mutex<Option<CachedWav>>,
    /// Held while a `.wav` request decodes a voice note, so concurrent first
    /// requests for one note decode it once, and `clear_wav_cache` waits for
    /// any in-flight decode to finish before clearing. Never taken by `shutdown`.
    wav_fill: Mutex<()>,
    #[cfg(test)]
    wav_decodes: AtomicU64,
    expected_host: String,
    shutdown: AtomicBool,
    /// Set by `reopen_listener`; the accept loop replaces its listener.
    reopen: AtomicBool,
    #[cfg(test)]
    reopens: AtomicU64,
    next_id: AtomicU64,
    tracker: Mutex<ConnTracker>,
    workers_done: Condvar,
}

struct ConnGuard {
    id: u64,
    state: Arc<ServerState>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut t = self.state.tracker.lock().expect("conn tracker");
        t.active.remove(&self.id);
        t.workers = t.workers.saturating_sub(1);
        if t.workers == 0 {
            self.state.workers_done.notify_all();
        }
    }
}

impl ServerState {
    fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    fn register_stream(self: &Arc<Self>, stream: &TcpStream) -> Option<ConnGuard> {
        let mut t = self.tracker.lock().expect("conn tracker");
        if self.is_shutdown() || t.active.len() >= MAX_CONCURRENT_STREAMS {
            return None;
        }
        let cloned = stream.try_clone().ok()?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        t.active.insert(id, cloned);
        t.workers += 1;
        Some(ConnGuard {
            id,
            state: Arc::clone(self),
        })
    }

    fn abort_all(&self) {
        let streams: Vec<TcpStream> = {
            let mut t = self.tracker.lock().expect("conn tracker");
            std::mem::take(&mut t.active).into_values().collect()
        };
        for s in streams {
            let _ = s.shutdown(Shutdown::Both);
        }
    }

    fn wait_for_workers(&self) {
        let mut t = self.tracker.lock().expect("conn tracker");
        while t.workers > 0 {
            t = self.workers_done.wait(t).expect("conn tracker");
        }
    }
}

/// Live loopback HTTP Range server tied to one unlocked vault session.
pub struct MediaStreamServer {
    addr: SocketAddr,
    state: Arc<ServerState>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl MediaStreamServer {
    /// Start listening on `127.0.0.1:0` with a fresh 256-bit random session token,
    /// reading `K_media` from the single shared [`MediaCache`] holder.
    pub fn start(cache: Arc<MediaCache>) -> Result<Self> {
        let listener = open_listener(SocketAddr::from(([127, 0, 0, 1], 0)))
            .context("binding loopback media stream server")?;
        let addr = listener
            .local_addr()
            .context("reading media stream server local_addr")?;
        ensure!(
            addr.ip().is_loopback(),
            "media stream server must bind loopback"
        );

        let mut token_raw = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(token_raw.as_mut());
        let token_hex = Zeroizing::new(HEXLOWER.encode(token_raw.as_ref()));
        let expected_host = format!("127.0.0.1:{}", addr.port());

        let state = Arc::new(ServerState {
            cache,
            token_hex: RwLock::new(Some(token_hex)),
            wav_cache: Mutex::new(None),
            wav_fill: Mutex::new(()),
            #[cfg(test)]
            wav_decodes: AtomicU64::new(0),
            expected_host,
            shutdown: AtomicBool::new(false),
            reopen: AtomicBool::new(false),
            #[cfg(test)]
            reopens: AtomicU64::new(0),
            next_id: AtomicU64::new(1),
            tracker: Mutex::new(ConnTracker::default()),
            workers_done: Condvar::new(),
        });

        let accept_state = state.clone();
        let handle = thread::Builder::new()
            .name("media-http".into())
            .spawn(move || accept_loop(listener, addr, accept_state))
            .context("spawning media stream server thread")?;

        Ok(Self {
            addr,
            state,
            accept_thread: Mutex::new(Some(handle)),
        })
    }

    /// Build the authenticated loopback URL for a 32-byte scoped video cache digest.
    /// Never log the returned URL.
    pub fn url_for_digest(&self, digest: &[u8; 32]) -> Result<String> {
        let guard = self.state.token_hex.read().expect("media server token");
        let token = guard
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("media stream server is shut down"))?;
        Ok(format!(
            "http://127.0.0.1:{}/{}/{}.mp4",
            self.addr.port(),
            token.as_str(),
            HEXLOWER.encode(digest)
        ))
    }

    /// Build the authenticated loopback URL for a 32-byte scoped audio cache digest.
    /// When `decode_wav` is `true`, serves an in-memory decoded PCM WAV stream
    /// (`Content-Type: audio/wav`) so platforms without native Ogg/Opus support
    /// (iOS/macOS/Linux) never write plaintext temp files. Never log the URL.
    pub fn url_for_audio(&self, digest: &[u8; 32], decode_wav: bool) -> Result<String> {
        let guard = self.state.token_hex.read().expect("media server token");
        let token = guard
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("media stream server is shut down"))?;
        let ext = if decode_wav { "wav" } else { "ogg" };
        Ok(format!(
            "http://127.0.0.1:{}/{}/{}.{ext}",
            self.addr.port(),
            token.as_str(),
            HEXLOWER.encode(digest)
        ))
    }

    #[cfg(test)]
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    #[cfg(test)]
    pub fn has_secrets(&self) -> bool {
        self.state
            .token_hex
            .read()
            .expect("media server token")
            .is_some()
    }

    #[cfg(test)]
    pub fn has_wav_cache(&self) -> bool {
        self.state.wav_cache.lock().expect("wav cache").is_some()
    }

    #[cfg(test)]
    pub fn wav_decode_count(&self) -> u64 {
        self.state.wav_decodes.load(Ordering::Acquire)
    }

    /// Have the accept loop close its listener and bind the same port again.
    /// iOS reclaims a suspended app's listening socket without any error the
    /// loop could see, after which every connection is refused. URLs already
    /// handed out stay valid, and connections being served are not touched.
    pub fn reopen_listener(&self) {
        self.state.reopen.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub fn reopen_count(&self) -> u64 {
        self.state.reopens.load(Ordering::Acquire)
    }

    /// Drop (and zeroize) the cached decoded WAV buffer, after the media cache
    /// it was decoded from has been cleared. Acquires `wav_fill` first so an
    /// in-flight decode cannot repopulate `wav_cache` after clear returns.
    pub fn clear_wav_cache(&self) {
        let _fill = self.state.wav_fill.lock().expect("wav fill");
        self.state.wav_cache.lock().expect("wav cache").take();
    }

    /// Immediately abort active HTTP streams, stop the accept loop (it polls
    /// the shutdown flag every [`ACCEPT_POLL_INTERVAL`]), wait for all
    /// connection workers to exit, and explicitly drop/zeroize the session
    /// token and cached decoded WAV buffer before Cold Lock completes.
    pub fn shutdown(&self) {
        if self.state.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        self.state.abort_all();
        if let Some(h) = self.accept_thread.lock().expect("accept thread").take() {
            let _ = h.join();
        }
        self.state.abort_all();
        self.state.wait_for_workers();
        // All workers have exited, so no read lock or Arc clone can survive.
        self.state
            .token_hex
            .write()
            .expect("media server token")
            .take();
        self.state.wav_cache.lock().expect("wav cache").take();
    }
}

impl Drop for MediaStreamServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn open_listener(addr: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn accept_loop(listener: TcpListener, addr: SocketAddr, state: Arc<ServerState>) {
    let mut listener = Some(listener);
    while !state.is_shutdown() {
        let Some(l) = &listener else {
            // The old listener is closed, so its port is free to bind again.
            match open_listener(addr) {
                Ok(l) => {
                    listener = Some(l);
                    #[cfg(test)]
                    state.reopens.fetch_add(1, Ordering::AcqRel);
                }
                Err(_) => thread::sleep(ACCEPT_ERR_BACKOFF),
            }
            continue;
        };
        match l.accept() {
            Ok((stream, _)) => {
                if state.is_shutdown() {
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let Some(guard) = state.register_stream(&stream) else {
                    let _ = write_error(&stream, 503, "Service Unavailable");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                if let Err(_e) = thread::Builder::new()
                    .name("media-http-conn".into())
                    .spawn(move || handle_connection(stream, guard))
                {
                    // `guard` drops automatically, deregistering the stream.
                }
            }
            Err(e) => {
                // Checked only once accept has nothing to hand over, so the
                // close rarely drops a waiting connection.
                if state.reopen.swap(false, Ordering::AcqRel) {
                    listener = None;
                } else if e.kind() == ErrorKind::WouldBlock {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                } else {
                    thread::sleep(ACCEPT_ERR_BACKOFF);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamFormat {
    RawMp4,
    RawOgg,
    DecodedWav,
}

fn handle_connection(mut stream: TcpStream, guard: ConnGuard) {
    let state = Arc::clone(&guard.state);
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let Ok(req) = read_http_request(&mut stream) else {
        let _ = write_error(&stream, 400, "Bad Request");
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };

    if state.is_shutdown() {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let is_head = match req.method.as_str() {
        "GET" => false,
        "HEAD" => true,
        _ => {
            let _ = write_error(&stream, 405, "Method Not Allowed");
            let _ = stream.shutdown(Shutdown::Both);
            return;
        }
    };

    // Strict `Host: 127.0.0.1:<port>` check (blocks DNS rebinding).
    if req.host.as_deref() != Some(state.expected_host.as_str()) {
        let _ = write_error(&stream, 403, "Forbidden");
        let _ = stream.shutdown(Shutdown::Both);
        return;
    }

    let token_guard = state.token_hex.read().expect("media server token");
    let Some(token_hex) = token_guard.as_ref() else {
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };

    // Strict path check: `/<64-hex-token>/<64-hex-digest>.(mp4|ogg|wav)`.
    let Some((digest, format)) = parse_and_auth_path(req.path.as_str(), token_hex.as_bytes())
    else {
        let _ = write_error(&stream, 403, "Forbidden");
        let _ = stream.shutdown(Shutdown::Both);
        return;
    };
    drop(token_guard);

    let blob_path = state
        .cache
        .blobs_dir()
        .join(format!("v2-{}.enc", HEXLOWER.encode(&digest)));

    match format {
        StreamFormat::RawMp4 | StreamFormat::RawOgg => {
            // Open once and validate exact file length + header (no double-open TOCTOU).
            let Ok((file, header)) = media::open_and_validate(&blob_path) else {
                let _ = write_error(&stream, 404, "Not Found");
                let _ = stream.shutdown(Shutdown::Both);
                return;
            };
            let expected_mime = match format {
                StreamFormat::RawMp4 => "video/mp4",
                StreamFormat::RawOgg => "audio/ogg",
                StreamFormat::DecodedWav => unreachable!(),
            };
            if header.mime != expected_mime {
                let _ = write_error(&stream, 404, "Not Found");
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            let total = header.plaintext_len;
            let Some((start, end, is_partial)) =
                resolve_range_or_416(&mut stream, req.range.as_deref(), total)
            else {
                return;
            };
            if !write_ok_headers(&mut stream, header.mime, total, start, end, is_partial) {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            if !is_head {
                let mut writer = AbortableWriter {
                    inner: &mut stream,
                    shutdown: &state.shutdown,
                };
                let _ = state.cache.with_media_key(|k_media| {
                    media::decrypt_open_range_to_writer(
                        file,
                        &header,
                        k_media,
                        &digest,
                        start,
                        end,
                        &mut writer,
                    )
                });
                let _ = stream.flush();
            }
        }
        StreamFormat::DecodedWav => {
            // Serve from single-note decoded WAV cache on repeat Range requests;
            // on miss, decrypt + decode once into a `Zeroizing<Vec<u8>>` buffer.
            // One request at a time fills the cache; the others wait and then
            // find it filled.
            let lookup = || {
                let g = state.wav_cache.lock().expect("wav cache");
                g.as_ref()
                    .filter(|c| c.digest == digest)
                    .map(|c| Arc::clone(&c.bytes))
            };
            let mut cached = lookup();
            let fill = if cached.is_none() {
                let g = state.wav_fill.lock().expect("wav fill");
                if state.is_shutdown() {
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
                cached = lookup();
                Some(g)
            } else {
                None
            };
            let wav = match cached {
                Some(b) => b,
                None => {
                    let Ok((file, header)) = media::open_and_validate(&blob_path) else {
                        let _ = write_error(&stream, 404, "Not Found");
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    };
                    if header.mime != "audio/ogg"
                        || header.plaintext_len > crate::media::VOICE_MAX_BYTES as u64
                    {
                        let _ = write_error(&stream, 404, "Not Found");
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    let mut ogg = Zeroizing::new(Vec::with_capacity(header.plaintext_len as usize));
                    let dec_res = state.cache.with_media_key(|k_media| {
                        media::decrypt_open_range_to_writer(
                            file,
                            &header,
                            k_media,
                            &digest,
                            0,
                            header.plaintext_len - 1,
                            &mut *ogg,
                        )
                    });
                    if dec_res.is_err() {
                        let _ = write_error(&stream, 500, "Internal Server Error");
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    if state.is_shutdown() {
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    let Ok(wav_raw) = crate::media::decode_ogg_opus_bytes_to_wav_bytes(&ogg) else {
                        let _ = write_error(&stream, 500, "Internal Server Error");
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    };
                    drop(ogg);
                    #[cfg(test)]
                    state.wav_decodes.fetch_add(1, Ordering::AcqRel);
                    let wav_arc = Arc::new(wav_raw);
                    if !state.is_shutdown() {
                        *state.wav_cache.lock().expect("wav cache") = Some(CachedWav {
                            digest,
                            bytes: Arc::clone(&wav_arc),
                        });
                    }
                    wav_arc
                }
            };
            drop(fill);
            let total = wav.len() as u64;
            let Some((start, end, is_partial)) =
                resolve_range_or_416(&mut stream, req.range.as_deref(), total)
            else {
                return;
            };
            if !write_ok_headers(&mut stream, "audio/wav", total, start, end, is_partial) {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            if !is_head {
                let mut writer = AbortableWriter {
                    inner: &mut stream,
                    shutdown: &state.shutdown,
                };
                let slice = &wav[start as usize..=end as usize];
                for chunk in slice.chunks(64 * 1024) {
                    if writer.write_all(chunk).is_err() {
                        break;
                    }
                }
                let _ = stream.flush();
            }
        }
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn resolve_range_or_416(
    stream: &mut TcpStream,
    range_hdr: Option<&str>,
    total: u64,
) -> Option<(u64, u64, bool)> {
    let parsed = match range_hdr {
        None if total > 0 => Ok((0u64, total - 1, false)),
        None => Err(()),
        Some(hdr) => parse_single_byte_range(hdr, total).map(|(s, e)| (s, e, true)),
    };
    match parsed {
        Ok(r) => Some(r),
        Err(()) => {
            let resp = format!(
                "HTTP/1.1 416 Range Not Satisfiable\r\n\
                 Content-Range: bytes */{total}\r\n\
                 Content-Length: 0\r\n\
                 Cache-Control: no-store, no-cache\r\n\
                 Pragma: no-cache\r\n\
                 Connection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.shutdown(Shutdown::Both);
            None
        }
    }
}

fn write_ok_headers(
    stream: &mut TcpStream,
    mime: &str,
    total: u64,
    start: u64,
    end: u64,
    is_partial: bool,
) -> bool {
    let content_len = end - start + 1;
    let head_resp = if is_partial {
        format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Content-Type: {mime}\r\n\
             Content-Length: {content_len}\r\n\
             Content-Range: bytes {start}-{end}/{total}\r\n\
             Accept-Ranges: bytes\r\n\
             Cache-Control: no-store, no-cache\r\n\
             Pragma: no-cache\r\n\
             Connection: close\r\n\r\n"
        )
    } else {
        format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: {mime}\r\n\
             Content-Length: {content_len}\r\n\
             Accept-Ranges: bytes\r\n\
             Cache-Control: no-store, no-cache\r\n\
             Pragma: no-cache\r\n\
             Connection: close\r\n\r\n"
        )
    };
    stream.write_all(head_resp.as_bytes()).is_ok()
}

struct AbortableWriter<'a> {
    inner: &'a mut TcpStream,
    shutdown: &'a AtomicBool,
}

impl Write for AbortableWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "vault locked",
            ));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ParsedRequest {
    method: String,
    path: Zeroizing<String>,
    host: Option<String>,
    range: Option<String>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest> {
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut chunk = Zeroizing::new([0u8; 512]);
    let header_end = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            anyhow::bail!("HTTP request header timeout");
        };
        let _ = stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))));
        let n = stream.read(chunk.as_mut())?;
        if n == 0 {
            anyhow::bail!("unexpected EOF reading request");
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        ensure!(buf.len() <= MAX_HEADER_BYTES, "HTTP headers too large");
    };

    let text = std::str::from_utf8(&buf[..header_end])?;
    let mut lines = text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing method"))?
        .to_owned();
    let path = Zeroizing::new(
        parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing path"))?
            .to_owned(),
    );
    let version = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP version"))?;
    ensure!(
        parts.next().is_none() && (version == "HTTP/1.1" || version == "HTTP/1.0"),
        "invalid request line"
    );

    let mut host = None;
    let mut range = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim();
            let val = value.trim();
            if key.eq_ignore_ascii_case("host") {
                ensure!(host.is_none(), "duplicate Host header");
                host = Some(val.to_owned());
            } else if key.eq_ignore_ascii_case("range") {
                range = Some(val.to_owned());
            }
        }
    }

    Ok(ParsedRequest {
        method,
        path,
        host,
        range,
    })
}

fn parse_and_auth_path(path: &str, expected_token: &[u8]) -> Option<([u8; 32], StreamFormat)> {
    let rest = path.strip_prefix('/')?;
    let (token, file) = rest.split_once('/')?;
    if file.contains('/') || file.contains('?') || file.contains('#') || file.contains("..") {
        return None;
    }
    if token.len() != expected_token.len() {
        return None;
    }
    if !bool::from(token.as_bytes().ct_eq(expected_token)) {
        return None;
    }
    let (hex_digest, format) = if let Some(h) = file.strip_suffix(".mp4") {
        (h, StreamFormat::RawMp4)
    } else if let Some(h) = file.strip_suffix(".ogg") {
        (h, StreamFormat::RawOgg)
    } else {
        (file.strip_suffix(".wav")?, StreamFormat::DecodedWav)
    };
    if hex_digest.len() != 64
        || !hex_digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let bytes = HEXLOWER.decode(hex_digest.as_bytes()).ok()?;
    let digest: [u8; 32] = bytes.try_into().ok()?;
    Some((digest, format))
}

fn parse_single_byte_range(header: &str, total: u64) -> std::result::Result<(u64, u64), ()> {
    if total == 0 {
        return Err(());
    }
    let spec = header.trim().strip_prefix("bytes=").ok_or(())?;
    // Multi-range requests aren't needed by AVPlayer/ExoPlayer; serve single ranges strictly.
    if spec.contains(',') {
        return Err(());
    }
    let (start_str, end_str) = spec.split_once('-').ok_or(())?;
    if start_str.is_empty() {
        // Suffix range: `bytes=-N`
        let suffix: u64 = end_str.parse().map_err(|_| ())?;
        if suffix == 0 {
            return Err(());
        }
        let start = total.saturating_sub(suffix);
        return Ok((start, total - 1));
    }
    let start: u64 = start_str.parse().map_err(|_| ())?;
    if start >= total {
        return Err(());
    }
    let end = if end_str.is_empty() {
        total - 1
    } else {
        let parsed: u64 = end_str.parse().map_err(|_| ())?;
        if parsed < start {
            return Err(());
        }
        parsed.min(total - 1)
    };
    Ok((start, end))
}

fn write_error(mut stream: &TcpStream, status: u16, reason: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Length: 0\r\n\
         Cache-Control: no-store, no-cache\r\n\
         Pragma: no-cache\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(resp.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn http_get(port: u16, raw_req: &str) -> (String, Vec<u8>) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8(resp[..split].to_vec()).unwrap();
        let body = resp[split + 4..].to_vec();
        (headers, body)
    }

    #[test]
    fn serves_full_head_and_range_requests_and_rejects_bad_token_or_host() {
        let dir = tempdir().unwrap();
        let k_media = Zeroizing::new([0x33u8; 32]);
        let cache = Arc::new(
            MediaCache::open_encrypted(dir.path(), crate::media::DEFAULT_CACHE_MAX_BYTES, k_media)
                .unwrap(),
        );
        let digest = [0x55u8; 32];
        let digest_hex = HEXLOWER.encode(&digest);
        let payload: Vec<u8> = (0..(media::MEDIA_CHUNK_PLAIN_LEN + 4321))
            .map(|i| (i * 17) as u8)
            .collect();
        cache
            .store_bytes(
                crate::media::ScopedAttachmentKey::from_raw_for_test(digest),
                "video/mp4",
                &payload,
            )
            .unwrap();

        let srv = Arc::new(MediaStreamServer::start(Arc::clone(&cache)).unwrap());
        let url = srv.url_for_digest(&digest).unwrap();
        let path = url
            .strip_prefix(&format!("http://127.0.0.1:{}", srv.port()))
            .unwrap();
        let port = srv.port();

        // 1. Valid Range request across chunk boundary.
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=65500-65600\r\n\r\n"
        );
        let (hdr, body) = http_get(port, &req);
        assert!(hdr.starts_with("HTTP/1.1 206 Partial Content"), "{hdr}");
        assert!(hdr.contains("Cache-Control: no-store, no-cache"), "{hdr}");
        assert!(hdr.contains("Content-Type: video/mp4"), "{hdr}");
        assert_eq!(body, &payload[65500..=65600]);

        // 2. Valid HEAD request returns Content-Length and empty body.
        let req = format!("HEAD {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (hdr, body) = http_get(port, &req);
        assert!(hdr.starts_with("HTTP/1.1 200 OK"), "{hdr}");
        assert!(
            hdr.contains(&format!("Content-Length: {}", payload.len())),
            "{hdr}"
        );
        assert!(body.is_empty());

        // 3. Wrong Host header is refused (403).
        let req = format!("GET {path} HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n");
        let (hdr, body) = http_get(port, &req);
        assert!(hdr.starts_with("HTTP/1.1 403 Forbidden"), "{hdr}");
        assert!(body.is_empty());

        // 4. Wrong token is refused (403).
        let bad_path = format!("/{}/{digest_hex}.mp4", "0".repeat(64));
        let req = format!("GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        let (hdr, body) = http_get(port, &req);
        assert!(hdr.starts_with("HTTP/1.1 403 Forbidden"), "{hdr}");
        assert!(body.is_empty());

        // 5. Out-of-bounds Range returns 416.
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=9999999-\r\n\r\n"
        );
        let (hdr, _) = http_get(port, &req);
        assert!(
            hdr.starts_with("HTTP/1.1 416 Range Not Satisfiable"),
            "{hdr}"
        );

        // 6. More than MAX_CONCURRENT_STREAMS sequential requests all succeed
        // (regression test for active connection cleanup).
        for _ in 0..(MAX_CONCURRENT_STREAMS * 2) {
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=0-15\r\n\r\n"
            );
            let (hdr, body) = http_get(port, &req);
            assert!(hdr.starts_with("HTTP/1.1 206 Partial Content"), "{hdr}");
            assert_eq!(body, &payload[0..=15]);
        }

        // 7. Shutdown closes listener, drains workers, and clears server-owned
        // secrets immediately even while another Arc reference survives.
        let held = Arc::clone(&srv);
        assert!(held.has_secrets());
        srv.shutdown();
        assert!(!held.has_secrets());
        assert!(held.url_for_digest(&digest).is_err());
        assert!(held.url_for_audio(&digest, true).is_err());
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[test]
    fn a_reopened_listener_serves_the_urls_already_handed_out() {
        let dir = tempdir().unwrap();
        let k_media = Zeroizing::new([0x33u8; 32]);
        let cache = Arc::new(
            MediaCache::open_encrypted(dir.path(), crate::media::DEFAULT_CACHE_MAX_BYTES, k_media)
                .unwrap(),
        );
        let digest = [0x66u8; 32];
        let payload = vec![7u8; 1000];
        cache
            .store_bytes(
                crate::media::ScopedAttachmentKey::from_raw_for_test(digest),
                "video/mp4",
                &payload,
            )
            .unwrap();
        let srv = MediaStreamServer::start(Arc::clone(&cache)).unwrap();
        let port = srv.port();
        let url = srv.url_for_digest(&digest).unwrap();
        let path = url
            .strip_prefix(&format!("http://127.0.0.1:{port}"))
            .unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        assert_eq!(http_get(port, &req).1, payload);

        srv.reopen_listener();
        let deadline = Instant::now() + Duration::from_secs(5);
        while srv.reopen_count() == 0 {
            assert!(Instant::now() < deadline, "the listener was not reopened");
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(srv.port(), port);
        assert_eq!(http_get(port, &req).1, payload);
        assert_eq!(srv.reopen_count(), 1);
    }

    #[test]
    fn serves_encrypted_ogg_and_decoded_wav_audio_streams() {
        let dir = tempdir().unwrap();
        let blobs_dir = dir.path().join("blobs");
        std::fs::create_dir_all(&blobs_dir).unwrap();

        // Build a tiny valid 0.4s mono 48 kHz WAV and encode it to Ogg/Opus.
        let wav_path = dir.path().join("in.wav");
        let samples = 48_000usize * 4 / 10;
        let data_bytes = (samples * 2) as u32;
        let mut raw_wav = Vec::with_capacity(44 + data_bytes as usize);
        raw_wav.extend_from_slice(b"RIFF");
        raw_wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
        raw_wav.extend_from_slice(b"WAVEfmt ");
        raw_wav.extend_from_slice(&16u32.to_le_bytes());
        raw_wav.extend_from_slice(&1u16.to_le_bytes());
        raw_wav.extend_from_slice(&1u16.to_le_bytes());
        raw_wav.extend_from_slice(&48_000u32.to_le_bytes());
        raw_wav.extend_from_slice(&(48_000u32 * 2).to_le_bytes());
        raw_wav.extend_from_slice(&2u16.to_le_bytes());
        raw_wav.extend_from_slice(&16u16.to_le_bytes());
        raw_wav.extend_from_slice(b"data");
        raw_wav.extend_from_slice(&data_bytes.to_le_bytes());
        for i in 0..samples {
            let s = ((i as f32 * 440.0 * 2.0 * std::f32::consts::PI / 48_000.0).sin() * 12_000.0)
                as i16;
            raw_wav.extend_from_slice(&s.to_le_bytes());
        }
        std::fs::write(&wav_path, &raw_wav).unwrap();
        let prepared = crate::media::prepare_voice_note(&wav_path).unwrap();

        let k_media = Zeroizing::new([0x77u8; 32]);
        let cache = Arc::new(
            MediaCache::open_encrypted(dir.path(), crate::media::DEFAULT_CACHE_MAX_BYTES, k_media)
                .unwrap(),
        );
        let digest = [0x99u8; 32];
        cache
            .store_bytes(
                crate::media::ScopedAttachmentKey::from_raw_for_test(digest),
                "audio/ogg",
                &prepared.bytes,
            )
            .unwrap();

        let srv = MediaStreamServer::start(Arc::clone(&cache)).unwrap();
        let port = srv.port();

        // 1. Raw .ogg endpoint returns exact Ogg/Opus bytes.
        let ogg_url = srv.url_for_audio(&digest, false).unwrap();
        let ogg_path = ogg_url
            .strip_prefix(&format!("http://127.0.0.1:{port}"))
            .unwrap();
        let (hdr, body) = http_get(
            port,
            &format!("GET {ogg_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(hdr.starts_with("HTTP/1.1 200 OK"), "{hdr}");
        assert!(hdr.contains("Content-Type: audio/ogg"), "{hdr}");
        assert_eq!(body, prepared.bytes);

        // 2. Decoded .wav endpoint serves valid PCM WAV with Range support and decodes only once.
        let wav_url = srv.url_for_audio(&digest, true).unwrap();
        let wav_path = wav_url
            .strip_prefix(&format!("http://127.0.0.1:{port}"))
            .unwrap();
        let (hdr, header_bytes) = http_get(
            port,
            &format!(
                "GET {wav_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=0-43\r\n\r\n"
            ),
        );
        assert!(hdr.starts_with("HTTP/1.1 206 Partial Content"), "{hdr}");
        assert!(hdr.contains("Content-Type: audio/wav"), "{hdr}");
        assert!(hdr.contains("Cache-Control: no-store, no-cache"), "{hdr}");
        assert_eq!(header_bytes.len(), 44);
        assert_eq!(&header_bytes[0..4], b"RIFF");
        assert_eq!(&header_bytes[8..12], b"WAVE");
        assert_eq!(srv.wav_decode_count(), 1);
        assert!(srv.has_wav_cache());

        // Second Range request reuses the cached WAV buffer without re-decoding.
        let (hdr2, body2) = http_get(
            port,
            &format!(
                "GET {wav_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nRange: bytes=44-143\r\n\r\n"
            ),
        );
        assert!(hdr2.starts_with("HTTP/1.1 206 Partial Content"), "{hdr2}");
        assert_eq!(body2.len(), 100);
        assert_eq!(srv.wav_decode_count(), 1);

        // 3. Requesting .mp4 for an audio/ogg blob returns 404.
        let mp4_url = srv.url_for_digest(&digest).unwrap();
        let mp4_path = mp4_url
            .strip_prefix(&format!("http://127.0.0.1:{port}"))
            .unwrap();
        let (hdr, _) = http_get(
            port,
            &format!("GET {mp4_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert!(hdr.starts_with("HTTP/1.1 404 Not Found"), "{hdr}");

        srv.shutdown();
        assert!(!srv.has_wav_cache());
        assert!(!srv.has_secrets());

        // 4. Concurrent first requests for one note decode it once, and clearing
        // the media cache's WAV buffer drops it.
        let srv2 = MediaStreamServer::start(Arc::clone(&cache)).unwrap();
        let port2 = srv2.port();
        let wav_url2 = srv2.url_for_audio(&digest, true).unwrap();
        let wav_path2 = wav_url2
            .strip_prefix(&format!("http://127.0.0.1:{port2}"))
            .unwrap()
            .to_owned();
        let barrier = Arc::new(std::sync::Barrier::new(4));
        let clients: Vec<_> = (0..4)
            .map(|_| {
                let barrier = Arc::clone(&barrier);
                let path = wav_path2.clone();
                thread::spawn(move || {
                    barrier.wait();
                    http_get(
                        port2,
                        &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port2}\r\n\r\n"),
                    )
                })
            })
            .collect();
        let bodies: Vec<Vec<u8>> = clients
            .into_iter()
            .map(|c| {
                let (hdr, body) = c.join().unwrap();
                assert!(hdr.starts_with("HTTP/1.1 200 OK"), "{hdr}");
                body
            })
            .collect();
        assert!(bodies.iter().all(|b| b == &bodies[0]));
        assert_eq!(srv2.wav_decode_count(), 1);
        assert!(srv2.has_wav_cache());
        srv2.clear_wav_cache();
        assert!(!srv2.has_wav_cache());
        srv2.shutdown();
    }
}
