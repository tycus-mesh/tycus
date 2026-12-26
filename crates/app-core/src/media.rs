//! Client-side photo, voice-note, and video preparation, ThumbHash & waveform
//! generation, 512 MiB LRU local media cache, auto-download preference
//! storage, and volatile transfer progress tracking (spec/media.md §7).

use std::collections::BTreeMap;
use std::f32::consts::PI;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Cursor, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail, ensure};
use data_encoding::HEXLOWER;
use image::codecs::jpeg::{JpegDecoder, JpegEncoder};
use image::imageops::FilterType;
use image::{DynamicImage, ImageDecoder, ImageReader, RgbImage};
use mesh_core::GroupTag;
use node::chat::AttachmentDescriptor;
use node::vault::media as vault_media;
use ogg::reading::PacketReader;
use ogg::writing::{PacketWriteEndInfo, PacketWriter};
use rand::Rng as _;
use rusty_opus::{Application, OpusDecoder, OpusEncoder};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Maximum longest edge (pixels) for client-prepared photos (spec/media.md §7).
pub const PHOTO_MAX_EDGE: u32 = 2048;
/// Maximum encoded photo payload size (2 MiB, spec/media.md §7).
pub const PHOTO_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Opus / RFC 7845 sample rate (Hz).
pub const VOICE_SAMPLE_RATE: u32 = 48_000;
/// Opus frame length at 48 kHz (20 ms).
const VOICE_FRAME_SAMPLES: usize = 960;
/// Target bitrate for mono Opus voice notes (24 kbps VBR, spec/media.md §7).
pub const VOICE_BITRATE_BPS: i32 = 24_000;
/// Maximum voice note duration (5 minutes, spec/media.md §7).
pub const VOICE_MAX_DURATION_MS: u32 = 300_000;
/// Minimum voice note duration to guard against accidental taps.
pub const VOICE_MIN_DURATION_MS: u32 = 300;
/// Maximum encoded voice note size (2 MiB, spec/media.md §7).
pub const VOICE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum prepared video payload size (25 MiB, spec/media.md §7).
pub const VIDEO_MAX_BYTES: usize = 25 * 1024 * 1024;
/// Quantized amplitude bars stored in `Attachment.preview` (spec/media.md §3, §7).
pub const VOICE_WAVEFORM_BARS: usize = 32;
/// Hard ceiling on raw input WAV file size before parsing (128 MiB).
const MAX_WAV_INPUT_BYTES: u64 = 128 * 1024 * 1024;
/// Hard ceiling on decoded playback samples per channel (6 min at 48 kHz).
const MAX_DECODE_FRAMES: usize = (VOICE_SAMPLE_RATE as usize) * 360;
/// Standard Opus lookahead at 48 kHz (6.5 ms = 312 samples, RFC 7845 §5.1).
const OPUS_PRE_SKIP: u16 = 312;
/// Default LRU local cache ceiling (512 MiB, spec/media.md §7).
pub const DEFAULT_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024;

/// Media category mirrored for FFI/UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaKind {
    Photo,
    Audio,
    Video,
}

impl From<node::chat::MediaKind> for MediaKind {
    fn from(k: node::chat::MediaKind) -> Self {
        match k {
            node::chat::MediaKind::Photo => Self::Photo,
            node::chat::MediaKind::Audio => Self::Audio,
            node::chat::MediaKind::Video => Self::Video,
        }
    }
}

/// UI-facing attachment metadata on a [`crate::Message`]. The 32-byte
/// ChaCha20-Poly1305 key stays inside `chat.db` / `app-core` and never crosses FFI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub media_kind: MediaKind,
    pub mime: String,
    pub blob_id: String,
    pub plaintext_size: u32,
    pub ciphertext_size: u32,
    pub width: u16,
    pub height: u16,
    pub duration_ms: u32,
    /// Inline preview bytes (ThumbHash for photo/video, waveform peaks for audio).
    pub preview: Vec<u8>,
    /// Local path to the decrypted file when cached on this device.
    pub local_path: Option<String>,
}

/// Current state of a client-side media upload or download.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaTransferState {
    Idle,
    Uploading,
    Downloading,
    Done,
    Failed,
}

/// Snapshot of a media transfer's progress and outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaTransfer {
    pub state: MediaTransferState,
    pub bytes_done: u32,
    pub bytes_total: u32,
    pub local_path: Option<String>,
    pub error: Option<String>,
}

impl Default for MediaTransfer {
    fn default() -> Self {
        Self {
            state: MediaTransferState::Idle,
            bytes_done: 0,
            bytes_total: 0,
            local_path: None,
            error: None,
        }
    }
}

/// Summary of the decrypted local media cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaCacheStats {
    pub bytes: u64,
    pub files: u32,
    pub max_bytes: u64,
}

/// User setting controlling automatic download of photos/voice notes <= 2 MiB
/// (spec/media.md §7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AutoDownloadPolicy {
    #[default]
    AnyIp,
    WifiOnly,
    Manual,
}

impl AutoDownloadPolicy {
    fn as_str(self) -> &'static str {
        match self {
            Self::AnyIp => "any_ip",
            Self::WifiOnly => "wifi_only",
            Self::Manual => "manual",
        }
    }

    fn parse(s: &str) -> Self {
        match s.trim() {
            "wifi_only" => Self::WifiOnly,
            "manual" => Self::Manual,
            _ => Self::AnyIp,
        }
    }
}

pub fn load_auto_download(data_dir: &Path) -> AutoDownloadPolicy {
    match fs::read_to_string(data_dir.join("media_auto_download")) {
        Ok(s) => AutoDownloadPolicy::parse(&s),
        Err(_) => AutoDownloadPolicy::AnyIp,
    }
}

pub fn save_auto_download(data_dir: &Path, policy: AutoDownloadPolicy) -> Result<()> {
    crate::write_atomically(&data_dir.join("media_auto_download"), policy.as_str())
}

/// Encoded photo ready for chunked AEAD encryption and `BlobPut`.
pub struct PreparedPhoto {
    pub bytes: Vec<u8>,
    pub mime: &'static str,
    pub width: u16,
    pub height: u16,
    pub thumbhash: Vec<u8>,
}

/// The largest photo taken from another member, in bytes: twice what a
/// sender makes today (spec/media.md §7).
pub const RECEIVED_PHOTO_MAX_BYTES: u32 = 4 * 1024 * 1024;
/// In pixels a side. Bounds the memory to decode and scale it.
const RECEIVED_PHOTO_MAX_EDGE: u32 = 4096;
/// In JPEG markers and in scans (passes over the image). Bound the time:
/// the decoder's grows with the square of the markers in the header, and a
/// scan of a few bytes can cost a whole pass. A sender's photo has 11
/// markers and one scan; a progressive JPEG has about 10 scans, and embedded
/// data can look like thousands of markers.
const RECEIVED_PHOTO_MAX_MARKERS: usize = 10_000;
const RECEIVED_PHOTO_MAX_SCANS: usize = 20;

/// Decode an image within the `image` crate's default memory budget
/// (512 MiB of decoded pixels) and apply its EXIF orientation (N17). No
/// limit on width or height: a long screenshot or a panorama is narrow in
/// the other direction.
fn decode_bounded_image(path: &Path, label: &str) -> Result<DynamicImage> {
    let decoder = ImageReader::open(path)
        .with_context(|| format!("opening {label} {}", path.display()))?
        .with_guessed_format()
        .with_context(|| format!("detecting {label} format of {}", path.display()))?
        .into_decoder()
        .with_context(|| format!("decoding {label} {}", path.display()))?;
    decode_within(decoder, image::Limits::default())
        .with_context(|| format!("decoding {label} {}", path.display()))
}

/// The pixels of `decoder`, upright. `limits` is held to here: making a
/// decoder does not apply its memory budget to the decoded pixels.
fn decode_within(
    mut decoder: impl ImageDecoder,
    mut limits: image::Limits,
) -> Result<DynamicImage> {
    limits
        .reserve(decoder.total_bytes())
        .context("image exceeds decode memory limit")?;
    decoder
        .set_limits(limits)
        .context("image exceeds decode limits")?;
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = DynamicImage::from_decoder(decoder).context("reading image pixels")?;
    img.apply_orientation(orientation);
    Ok(img)
}

/// Read an image from `path`, apply its EXIF orientation, downscale longest
/// edge to `<= 2048` px, strip all EXIF/metadata by re-encoding fresh RGB
/// pixels as JPEG (`<= 2 MiB`), and compute its ThumbHash preview
/// (spec/media.md §7).
pub fn prepare_photo(path: &Path) -> Result<PreparedPhoto> {
    encode_photo(decode_bounded_image(path, "photo")?)
}

/// A photo received from another member, as this node's own encoding of
/// it: decoded here as a JPEG, the only format a sender makes, then scaled
/// and encoded as a sender does ([`prepare_photo`]). The app decodes what
/// it draws at full pixel size with the engine's own parsers, and a file
/// of a few hundred kilobytes can claim dimensions that take gigabytes
/// there (N46); a check of the received header here does not hold, because
/// the two parsers can be made to disagree on the size. So the app is
/// never given the received bytes.
///
/// JPEG alone, so that the side limit bounds the memory: the WebP decoder
/// allocates for a frame larger than the size it reports.
pub fn reencode_received_photo(bytes: &[u8]) -> Result<Vec<u8>> {
    // One at a time: the largest photo takes about 200 MiB to decode and
    // scale, and a member can send many at once.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(RECEIVED_PHOTO_MAX_EDGE);
    limits.max_image_height = Some(RECEIVED_PHOTO_MAX_EDGE);
    // Counted wherever they stand, inside a segment's data too: 0xff, then
    // neither a stuffed zero nor a fill byte. 0xda starts a scan.
    let (mut markers, mut scans) = (0, 0);
    for pair in bytes.windows(2) {
        if pair[0] == 0xff && !matches!(pair[1], 0x00 | 0xff) {
            markers += 1;
            scans += usize::from(pair[1] == 0xda);
        }
    }
    ensure!(
        markers <= RECEIVED_PHOTO_MAX_MARKERS && scans <= RECEIVED_PHOTO_MAX_SCANS,
        "received photo has too many JPEG markers ({markers}) or scans ({scans})"
    );
    let decoder = JpegDecoder::new(Cursor::new(bytes)).context("received photo is not a JPEG")?;
    let img = decode_within(decoder, limits).context("decoding received photo")?;
    Ok(encode_photo(img)?.bytes)
}

/// Downscale `img` to the photo size limit and encode it as a clean JPEG
/// with its ThumbHash preview (spec/media.md §7).
fn encode_photo(mut img: DynamicImage) -> Result<PreparedPhoto> {
    if img.width() > PHOTO_MAX_EDGE || img.height() > PHOTO_MAX_EDGE {
        img = img.resize(PHOTO_MAX_EDGE, PHOTO_MAX_EDGE, FilterType::Triangle);
    }

    let width = u16::try_from(img.width()).context("photo width overflows u16")?;
    let height = u16::try_from(img.height()).context("photo height overflows u16")?;
    ensure!(width > 0 && height > 0, "photo has zero dimension");

    // Compute ThumbHash from a small <= 64x64 thumbnail before RGB flattening.
    let thumb = img.thumbnail(64, 64).to_rgba8();
    let thumbhash = encode_thumbhash(
        thumb.width() as usize,
        thumb.height() as usize,
        thumb.as_raw(),
    );

    // Flatten alpha onto white so transparent PNG/WebP encodes cleanly as JPEG.
    let rgb = flatten_to_rgb(&img);

    // Encode clean stripped JPEG, stepping down quality if needed to stay <= 2 MiB.
    for quality in [80u8, 70, 60, 50, 40] {
        let mut buf = Vec::new();
        let mut enc = JpegEncoder::new_with_quality(&mut buf, quality);
        enc.encode(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )
        .context("encoding JPEG photo")?;
        if buf.len() <= PHOTO_MAX_BYTES {
            return Ok(PreparedPhoto {
                bytes: buf,
                mime: "image/jpeg",
                width,
                height,
                thumbhash,
            });
        }
    }
    bail!("photo exceeds the 2 MiB limit even after compression")
}

fn flatten_to_rgb(img: &DynamicImage) -> RgbImage {
    if !img.color().has_alpha() {
        return img.to_rgb8();
    }
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    let mut out = RgbImage::new(w, h);
    for (dst, src) in out.pixels_mut().zip(rgba.pixels()) {
        let a = u16::from(src[3]);
        let inv = 255 - a;
        dst[0] = ((u16::from(src[0]) * a + 255 * inv) / 255) as u8;
        dst[1] = ((u16::from(src[1]) * a + 255 * inv) / 255) as u8;
        dst[2] = ((u16::from(src[2]) * a + 255 * inv) / 255) as u8;
    }
    out
}

/// Evan Wallace's ThumbHash encoder (RGBA8 input with width, height <= 100).
/// Produces a compact ~25–35 byte preview matching `app/lib/ui/thumbhash.dart`.
pub fn encode_thumbhash(w: usize, h: usize, rgba: &[u8]) -> Vec<u8> {
    assert!(w <= 100 && h <= 100 && w > 0 && h > 0);
    assert_eq!(rgba.len(), w * h * 4);

    let mut avg_r = 0.0f32;
    let mut avg_g = 0.0f32;
    let mut avg_b = 0.0f32;
    let mut avg_a = 0.0f32;
    for px in rgba.chunks_exact(4) {
        let alpha = f32::from(px[3]) / 255.0;
        avg_r += alpha / 255.0 * f32::from(px[0]);
        avg_g += alpha / 255.0 * f32::from(px[1]);
        avg_b += alpha / 255.0 * f32::from(px[2]);
        avg_a += alpha;
    }
    if avg_a > 0.0 {
        avg_r /= avg_a;
        avg_g /= avg_a;
        avg_b /= avg_a;
    }

    let has_alpha = avg_a < (w * h) as f32;
    let l_limit = if has_alpha { 5usize } else { 7usize };
    let lx = (((l_limit * w) as f32 / w.max(h) as f32).round() as usize).max(1);
    let ly = (((l_limit * h) as f32 / w.max(h) as f32).round() as usize).max(1);

    let n = w * h;
    let mut l = vec![0.0f32; n];
    let mut p = vec![0.0f32; n];
    let mut q = vec![0.0f32; n];
    let mut a = vec![0.0f32; n];

    for (i, px) in rgba.chunks_exact(4).enumerate() {
        let alpha = f32::from(px[3]) / 255.0;
        let r = avg_r * (1.0 - alpha) + alpha / 255.0 * f32::from(px[0]);
        let g = avg_g * (1.0 - alpha) + alpha / 255.0 * f32::from(px[1]);
        let b = avg_b * (1.0 - alpha) + alpha / 255.0 * f32::from(px[2]);
        l[i] = (r + g + b) / 3.0;
        p[i] = (r + g) / 2.0 - b;
        q[i] = r - g;
        a[i] = alpha;
    }

    let encode_channel = |channel: &[f32], nx: usize, ny: usize| -> (f32, Vec<f32>, f32) {
        let mut dc = 0.0f32;
        let mut ac = Vec::new();
        let mut scale = 0.0f32;
        let mut fx = vec![0.0f32; w];
        for cy in 0..ny {
            let mut cx = 0usize;
            while cx * ny < nx * (ny - cy) {
                let mut f = 0.0f32;
                for (x, fx_slot) in fx.iter_mut().enumerate() {
                    *fx_slot = (PI / w as f32 * cx as f32 * (x as f32 + 0.5)).cos();
                }
                for y in 0..h {
                    let fy = (PI / h as f32 * cy as f32 * (y as f32 + 0.5)).cos();
                    let row = &channel[y * w..(y + 1) * w];
                    for x in 0..w {
                        f += row[x] * fx[x] * fy;
                    }
                }
                f /= (w * h) as f32;
                if cx > 0 || cy > 0 {
                    ac.push(f);
                    scale = scale.max(f.abs());
                } else {
                    dc = f;
                }
                cx += 1;
            }
        }
        if scale > 0.0 {
            for v in &mut ac {
                *v = 0.5 + 0.5 / scale * *v;
            }
        }
        (dc, ac, scale)
    };

    let (l_dc, l_ac, l_scale) = encode_channel(&l, lx.max(3), ly.max(3));
    let (p_dc, p_ac, p_scale) = encode_channel(&p, 3, 3);
    let (q_dc, q_ac, q_scale) = encode_channel(&q, 3, 3);
    let (a_dc, a_ac, a_scale) = if has_alpha {
        encode_channel(&a, 5, 5)
    } else {
        (1.0, Vec::new(), 1.0)
    };

    let is_landscape = w > h;
    let header24: u32 = ((63.0 * l_dc).round() as u32)
        | (((31.5 + 31.5 * p_dc).round() as u32) << 6)
        | (((31.5 + 31.5 * q_dc).round() as u32) << 12)
        | (((31.0 * l_scale).round() as u32) << 18)
        | (u32::from(has_alpha) << 23);
    let header16: u16 = (if is_landscape { ly } else { lx } as u16)
        | (((63.0 * p_scale).round() as u16) << 3)
        | (((63.0 * q_scale).round() as u16) << 9)
        | (u16::from(is_landscape) << 15);

    let mut hash = vec![
        (header24 & 0xff) as u8,
        ((header24 >> 8) & 0xff) as u8,
        ((header24 >> 16) & 0xff) as u8,
        (header16 & 0xff) as u8,
        ((header16 >> 8) & 0xff) as u8,
    ];
    if has_alpha {
        hash.push(((15.0 * a_dc).round() as u8) | (((15.0 * a_scale).round() as u8) << 4));
    }

    let mut ac_index = 0usize;
    let mut write_ac = |ac: &[f32]| {
        for &f in ac {
            let v = (15.0 * f).round().clamp(0.0, 15.0) as u8;
            if ac_index.is_multiple_of(2) {
                hash.push(v);
            } else {
                let last = hash.last_mut().expect("pushed on even index");
                *last |= v << 4;
            }
            ac_index += 1;
        }
    };
    write_ac(&l_ac);
    write_ac(&p_ac);
    write_ac(&q_ac);
    if has_alpha {
        write_ac(&a_ac);
    }
    hash
}

/// Encoded Ogg/Opus voice note ready for chunked AEAD encryption and `BlobPut`.
pub struct PreparedVoiceNote {
    pub bytes: Vec<u8>,
    pub mime: &'static str,
    pub duration_ms: u32,
    pub waveform: Vec<u8>,
}

/// Read an uncompressed PCM/float WAV file from `path`, strip all non-audio
/// chunks/metadata, downmix/resample to mono 48 kHz, validate duration
/// (`300 ms..=5 min`), compute 32 quantized amplitude bars (`0..=255`), and
/// encode as mono 24 kbps VBR Opus inside an RFC 7845 Ogg container
/// (`audio/ogg`, `<= 2 MiB`, spec/media.md §3, §7).
pub fn prepare_voice_note(path: &Path) -> Result<PreparedVoiceNote> {
    let meta = fs::metadata(path)
        .with_context(|| format!("reading voice note metadata {}", path.display()))?;
    ensure!(
        meta.len() <= MAX_WAV_INPUT_BYTES,
        "voice note input exceeds maximum size"
    );
    let raw = fs::read(path).with_context(|| format!("reading voice note {}", path.display()))?;
    let (mono, sample_rate) = parse_wav_mono(&raw)?;
    ensure!(!mono.is_empty(), "voice note is empty");

    let duration_ms_u64 = (mono.len() as u64).saturating_mul(1000) / u64::from(sample_rate);
    ensure!(
        duration_ms_u64 >= u64::from(VOICE_MIN_DURATION_MS),
        "voice note is too short"
    );
    ensure!(
        duration_ms_u64 <= u64::from(VOICE_MAX_DURATION_MS),
        "voice note exceeds the 5-minute limit"
    );
    let duration_ms = duration_ms_u64 as u32;

    let pcm_48k = if sample_rate == VOICE_SAMPLE_RATE {
        mono
    } else {
        resample_linear(&mono, sample_rate, VOICE_SAMPLE_RATE)
    };
    let waveform = compute_waveform_peaks(&pcm_48k, VOICE_WAVEFORM_BARS);
    let bytes = encode_ogg_opus_mono(&pcm_48k)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= VOICE_MAX_BYTES,
        "voice note exceeds the 2 MiB limit ({} bytes)",
        bytes.len()
    );

    Ok(PreparedVoiceNote {
        bytes,
        mime: "audio/ogg",
        duration_ms,
        waveform,
    })
}

/// Compute `bars` quantized amplitude peaks (`0..=255`) from mono `f32` samples
/// for `Attachment.preview` (spec/media.md §3, §7).
pub fn compute_waveform_peaks(samples: &[f32], bars: usize) -> Vec<u8> {
    if bars == 0 {
        return Vec::new();
    }
    if samples.is_empty() {
        return vec![0u8; bars];
    }
    let mut rms_vals = vec![0.0f32; bars];
    let mut max_rms = 0.0f32;
    let total = samples.len();
    for (i, slot) in rms_vals.iter_mut().enumerate() {
        let start = i * total / bars;
        let end = ((i + 1) * total / bars).max(start + 1).min(total);
        let slice = &samples[start..end];
        let mean_sq = slice.iter().map(|&s| s * s).sum::<f32>() / (slice.len() as f32);
        let rms = mean_sq.sqrt();
        *slot = rms;
        if rms > max_rms {
            max_rms = rms;
        }
    }
    if max_rms <= 1e-6 {
        return vec![0u8; bars];
    }
    // Keep very quiet room-noise recordings from normalizing to full scale
    // while giving normal speech good visual contrast.
    let norm = max_rms.max(0.05);
    rms_vals
        .into_iter()
        .map(|v| {
            let scaled = (v / norm).clamp(0.0, 1.0).powf(0.75);
            (scaled * 255.0).round().clamp(0.0, 255.0) as u8
        })
        .collect()
}

/// Deterministic filename-safe cache key for temporary decoded playback WAVs.
pub fn playback_cache_key(path: &Path) -> String {
    HEXLOWER.encode(&Sha256::digest(path.as_os_str().as_encoded_bytes()))
}

/// Decode an RFC 7845 Ogg/Opus file at `src` into a 48 kHz 16-bit PCM WAV file
/// at `dst` (used for iOS playback where `AVPlayer` lacks native `.ogg`).
pub fn decode_ogg_opus_to_wav(src: &Path, dst: &Path) -> Result<()> {
    let file = File::open(src).with_context(|| format!("opening audio {}", src.display()))?;
    let (decoded, range, channels) = decode_ogg_opus_reader(BufReader::new(file))?;
    write_wav_pcm16(dst, &decoded[range], VOICE_SAMPLE_RATE, channels as u16)
}

/// Decode an in-memory RFC 7845 Ogg/Opus payload into an in-memory 48 kHz
/// 16-bit PCM WAV buffer without touching disk (spec/vault.md §4.3).
pub fn decode_ogg_opus_bytes_to_wav_bytes(ogg_bytes: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let (decoded, range, channels) = decode_ogg_opus_reader(Cursor::new(ogg_bytes))?;
    let samples = &decoded[range];
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(44 + samples.len() * 2));
    write_wav_pcm16_to_writer(&mut *out, samples, VOICE_SAMPLE_RATE, channels as u16)?;
    Ok(out)
}

fn decode_ogg_opus_reader<R: std::io::Read + std::io::Seek>(
    src: R,
) -> Result<(Vec<i16>, std::ops::Range<usize>, usize)> {
    let mut reader = PacketReader::new(src);

    let head = reader
        .read_packet()
        .context("reading Ogg OpusHead packet")?
        .ok_or_else(|| anyhow::anyhow!("empty Ogg stream"))?;
    ensure!(
        head.data.len() >= 19 && &head.data[..8] == b"OpusHead",
        "not an Ogg Opus stream"
    );
    ensure!(head.data[8] == 1, "unsupported OpusHead version");
    let channels = usize::from(head.data[9]);
    ensure!(
        channels == 1 || channels == 2,
        "unsupported Opus channel count ({channels})"
    );
    let pre_skip = usize::from(u16::from_le_bytes([head.data[10], head.data[11]]));

    let tags = reader
        .read_packet()
        .context("reading Ogg OpusTags packet")?
        .ok_or_else(|| anyhow::anyhow!("missing OpusTags packet"))?;
    ensure!(
        tags.data.len() >= 8 && &tags.data[..8] == b"OpusTags",
        "missing OpusTags header"
    );

    let mut decoder = OpusDecoder::new(VOICE_SAMPLE_RATE as i32, channels)
        .map_err(|e| anyhow::anyhow!("creating Opus decoder: {e:?}"))?;
    // Max Opus packet duration is 120 ms = 5760 samples/channel at 48 kHz.
    let max_frame = 5760usize;
    let mut frame_buf = vec![0.0f32; max_frame * channels];
    let mut decoded = Vec::<i16>::new();
    let mut last_granule = 0u64;

    while let Some(pkt) = reader.read_packet().context("reading Ogg audio packet")? {
        if pkt.data.is_empty() {
            continue;
        }
        let n = decoder
            .decode(&pkt.data, max_frame, &mut frame_buf)
            .map_err(|e| anyhow::anyhow!("decoding Opus packet: {e:?}"))?;
        let new_frames = decoded.len() / channels + n;
        ensure!(
            new_frames <= MAX_DECODE_FRAMES,
            "decoded audio exceeds maximum allowed duration"
        );
        decoded.extend(
            frame_buf[..n * channels]
                .iter()
                .map(|&s| (s.clamp(-1.0, 1.0) * 32767.0).round() as i16),
        );
        let gp = pkt.absgp_page();
        if gp > 0 {
            last_granule = gp;
        }
    }

    let total_frames = decoded.len() / channels;
    let start_frame = pre_skip.min(total_frames);
    let end_frame = if last_granule > 0 {
        usize::try_from(last_granule)
            .unwrap_or(usize::MAX)
            .min(total_frames)
            .max(start_frame)
    } else {
        total_frames
    };
    Ok((
        decoded,
        (start_frame * channels)..(end_frame * channels),
        channels,
    ))
}

fn encode_ogg_opus_mono(pcm_48k: &[f32]) -> Result<Vec<u8>> {
    let mut encoder = OpusEncoder::new(VOICE_SAMPLE_RATE as i32, 1, Application::Voip)
        .map_err(|e| anyhow::anyhow!("creating Opus encoder: {e:?}"))?;
    encoder.bitrate_bps = VOICE_BITRATE_BPS;

    let pre_skip = OPUS_PRE_SKIP;
    let mut out = Vec::new();
    let serial: u32 = rand::rng().random();
    let mut writer = PacketWriter::new(&mut out);

    // RFC 7845 §5.1 OpusHead (19 bytes, channel mapping family 0 = mono/stereo).
    let mut opus_head = Vec::with_capacity(19);
    opus_head.extend_from_slice(b"OpusHead");
    opus_head.push(1); // version
    opus_head.push(1); // mono
    opus_head.extend_from_slice(&pre_skip.to_le_bytes());
    opus_head.extend_from_slice(&VOICE_SAMPLE_RATE.to_le_bytes());
    opus_head.extend_from_slice(&0i16.to_le_bytes()); // output gain
    opus_head.push(0); // channel mapping family
    writer
        .write_packet(opus_head, serial, PacketWriteEndInfo::EndPage, 0)
        .context("writing OpusHead page")?;

    // RFC 7845 §5.2 OpusTags (minimal vendor tag, zero user/device metadata).
    let vendor = b"tycus";
    let mut opus_tags = Vec::with_capacity(8 + 4 + vendor.len() + 4);
    opus_tags.extend_from_slice(b"OpusTags");
    opus_tags.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    opus_tags.extend_from_slice(vendor);
    opus_tags.extend_from_slice(&0u32.to_le_bytes());
    writer
        .write_packet(opus_tags, serial, PacketWriteEndInfo::EndPage, 0)
        .context("writing OpusTags page")?;

    // Append pre_skip trailing zeros so the encoder flushes the tail samples,
    // then pad to a whole 20 ms Opus frame.
    let target_len = pcm_48k.len() + usize::from(pre_skip);
    let total_frames = target_len.div_ceil(VOICE_FRAME_SAMPLES).max(1);
    let mut frame = [0.0f32; VOICE_FRAME_SAMPLES];
    let mut packet = [0u8; 4000];
    let final_granule = (pcm_48k.len() + usize::from(pre_skip)) as u64;

    for idx in 0..total_frames {
        let start = idx * VOICE_FRAME_SAMPLES;
        frame.fill(0.0);
        if start < pcm_48k.len() {
            let copy_len = (pcm_48k.len() - start).min(VOICE_FRAME_SAMPLES);
            frame[..copy_len].copy_from_slice(&pcm_48k[start..start + copy_len]);
        }
        let n = encoder
            .encode(&frame, VOICE_FRAME_SAMPLES, &mut packet)
            .map_err(|e| anyhow::anyhow!("encoding Opus frame: {e:?}"))?;
        let is_last = idx + 1 == total_frames;
        let end_info = if is_last {
            PacketWriteEndInfo::EndStream
        } else if (idx + 1) % 50 == 0 {
            // Flush a page every ~1 s for smooth seeking.
            PacketWriteEndInfo::EndPage
        } else {
            PacketWriteEndInfo::NormalPacket
        };
        let granule = if is_last {
            final_granule
        } else {
            ((idx + 1) * VOICE_FRAME_SAMPLES) as u64
        };
        writer
            .write_packet(packet[..n].to_vec(), serial, end_info, granule)
            .context("writing Ogg Opus packet")?;
    }

    drop(writer);
    Ok(out)
}

fn parse_wav_mono(raw: &[u8]) -> Result<(Vec<f32>, u32)> {
    ensure!(
        raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WAVE",
        "voice note is not a valid WAV file"
    );

    let mut audio_format: Option<u16> = None;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_slice: Option<&[u8]> = None;

    let mut pos = 12usize;
    while pos + 8 <= raw.len() {
        let id = &raw[pos..pos + 4];
        let size = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        // Not `pos + size`: that wraps on 32-bit Android.
        ensure!(size <= raw.len() - pos, "truncated WAV chunk");
        let body = &raw[pos..pos + size];
        if id == b"fmt " {
            ensure!(body.len() >= 16, "truncated WAV fmt chunk");
            let mut fmt = u16::from_le_bytes([body[0], body[1]]);
            channels = u16::from_le_bytes([body[2], body[3]]);
            sample_rate = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
            bits_per_sample = u16::from_le_bytes([body[14], body[15]]);
            if fmt == 0xFFFE && body.len() >= 26 {
                // WAVE_FORMAT_EXTENSIBLE: subformat GUID starts with 2-byte tag.
                fmt = u16::from_le_bytes([body[24], body[25]]);
            }
            audio_format = Some(fmt);
        } else if id == b"data" {
            data_slice = Some(body);
        }
        // RIFF chunks are padded to even byte boundaries.
        pos += size + (size & 1);
    }

    let fmt = audio_format.ok_or_else(|| anyhow::anyhow!("WAV missing fmt chunk"))?;
    let data = data_slice.ok_or_else(|| anyhow::anyhow!("WAV missing data chunk"))?;
    ensure!(
        (1..=8).contains(&channels),
        "unsupported WAV channel count ({channels})"
    );
    ensure!(
        (8_000..=192_000).contains(&sample_rate),
        "unsupported WAV sample rate ({sample_rate} Hz)"
    );

    let ch = usize::from(channels);
    let mono = match (fmt, bits_per_sample) {
        (1, 16) => {
            let frame_bytes = 2 * ch;
            let frames = data.len() / frame_bytes;
            let mut out = Vec::with_capacity(frames);
            for f in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0f32;
                for c in f.chunks_exact(2) {
                    sum += f32::from(i16::from_le_bytes([c[0], c[1]])) / 32768.0;
                }
                out.push(sum / (ch as f32));
            }
            out
        }
        (3, 32) => {
            let frame_bytes = 4 * ch;
            let frames = data.len() / frame_bytes;
            let mut out = Vec::with_capacity(frames);
            for f in data.chunks_exact(frame_bytes) {
                let mut sum = 0.0f32;
                for c in f.chunks_exact(4) {
                    let s = f32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                    sum += if s.is_finite() {
                        s.clamp(-1.0, 1.0)
                    } else {
                        0.0
                    };
                }
                out.push(sum / (ch as f32));
            }
            out
        }
        _ => bail!(
            "unsupported WAV encoding (format={fmt}, bits={bits_per_sample}); expected 16-bit PCM or 32-bit float"
        ),
    };

    Ok((mono, sample_rate))
}

fn resample_linear(input: &[f32], src_rate: u32, dst_rate: u32) -> Vec<f32> {
    if input.is_empty() || src_rate == dst_rate {
        return input.to_vec();
    }
    let out_len = ((input.len() as u64).saturating_mul(u64::from(dst_rate)) / u64::from(src_rate))
        .max(1) as usize;
    let ratio = f64::from(src_rate) / f64::from(dst_rate);
    let mut out = Vec::with_capacity(out_len);
    let last = input.len() - 1;
    for i in 0..out_len {
        let src_pos = (i as f64) * ratio;
        let idx = (src_pos.floor() as usize).min(last);
        let frac = (src_pos - (idx as f64)) as f32;
        let a = input[idx];
        let b = input[(idx + 1).min(last)];
        out.push(a + (b - a) * frac);
    }
    out
}

fn write_wav_pcm16(dst: &Path, samples: &[i16], sample_rate: u32, channels: u16) -> Result<()> {
    let file = File::create(dst).with_context(|| format!("creating WAV {}", dst.display()))?;
    let mut w = BufWriter::new(file);
    write_wav_pcm16_to_writer(&mut w, samples, sample_rate, channels)
}

fn write_wav_pcm16_to_writer<W: std::io::Write>(
    w: &mut W,
    samples: &[i16],
    sample_rate: u32,
    channels: u16,
) -> Result<()> {
    let data_bytes = u32::try_from(samples.len().saturating_mul(2))
        .context("decoded WAV exceeds 4 GiB RIFF limit")?;
    let riff_size = 36u32
        .checked_add(data_bytes)
        .ok_or_else(|| anyhow::anyhow!("decoded WAV exceeds RIFF limit"))?;
    let byte_rate = sample_rate * u32::from(channels) * 2;
    let block_align = channels * 2;

    w.write_all(b"RIFF")?;
    w.write_all(&riff_size.to_le_bytes())?;
    w.write_all(b"WAVE")?;
    w.write_all(b"fmt ")?;
    w.write_all(&16u32.to_le_bytes())?;
    w.write_all(&1u16.to_le_bytes())?; // PCM
    w.write_all(&channels.to_le_bytes())?;
    w.write_all(&sample_rate.to_le_bytes())?;
    w.write_all(&byte_rate.to_le_bytes())?;
    w.write_all(&block_align.to_le_bytes())?;
    w.write_all(&16u16.to_le_bytes())?;
    w.write_all(b"data")?;
    w.write_all(&data_bytes.to_le_bytes())?;
    for &pcm in samples {
        w.write_all(&pcm.to_le_bytes())?;
    }
    w.flush()?;
    Ok(())
}

/// Validated MP4 video and poster ThumbHash ready for streaming chunked AEAD
/// encryption and `BlobPut` (spec/media.md §7).
pub struct PreparedVideo {
    pub path: PathBuf,
    pub mime: &'static str,
    pub width: u16,
    pub height: u16,
    pub duration_ms: u32,
    pub thumbhash: Vec<u8>,
}

/// Validate a client-transcoded H.264/AAC MP4 video at `video_path` (`> 0` and
/// `<= 25 MiB`, ISO-BMFF `ftyp` header) and compute a ThumbHash preview from
/// `poster_path` when supplied (spec/media.md §3, §7).
pub fn prepare_video(
    video_path: &Path,
    poster_path: Option<&Path>,
    mut width: u16,
    mut height: u16,
    duration_ms: u32,
) -> Result<PreparedVideo> {
    let meta = fs::metadata(video_path)
        .with_context(|| format!("reading video metadata {}", video_path.display()))?;
    ensure!(meta.is_file(), "video path is not a regular file");
    let file_len = meta.len();
    ensure!(file_len > 0, "video file is empty");
    ensure!(
        file_len <= VIDEO_MAX_BYTES as u64,
        "video exceeds the 25 MiB limit ({} bytes)",
        file_len
    );

    // Verify ISO-BMFF container header (`ftyp` box) so non-MP4 files fail fast.
    let mut header = [0u8; 16];
    let mut f = File::open(video_path)
        .with_context(|| format!("opening video {}", video_path.display()))?;
    let mut read = 0usize;
    while read < header.len() {
        let n = f.read(&mut header[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    ensure!(read >= 12, "video file is too short to be a valid MP4");
    ensure!(
        &header[4..8] == b"ftyp",
        "video is not a valid MP4 container (missing ftyp box)"
    );
    let box_size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let box_len = if box_size == 1 {
        ensure!(read >= 16, "truncated extended MP4 ftyp header");
        u64::from_be_bytes([
            header[8], header[9], header[10], header[11], header[12], header[13], header[14],
            header[15],
        ])
    } else {
        u64::from(box_size)
    };
    let min_box = if box_size == 1 { 16 } else { 12 };
    ensure!(
        box_len >= min_box && box_len <= file_len,
        "invalid MP4 ftyp box size ({box_len})"
    );

    let thumbhash = match poster_path {
        Some(p) => {
            let img = decode_bounded_image(p, "video poster")?;
            if (width == 0 || height == 0) && img.width() > 0 && img.height() > 0 {
                width = u16::try_from(img.width().min(u32::from(u16::MAX))).unwrap_or(0);
                height = u16::try_from(img.height().min(u32::from(u16::MAX))).unwrap_or(0);
            }
            let thumb = img.thumbnail(64, 64).to_rgba8();
            encode_thumbhash(
                thumb.width() as usize,
                thumb.height() as usize,
                thumb.as_raw(),
            )
        }
        None => Vec::new(),
    };

    Ok(PreparedVideo {
        path: video_path.to_path_buf(),
        mime: "video/mp4",
        width,
        height,
        duration_ms,
        thumbhash,
    })
}

fn ext_for_mime(mime: &str) -> &'static str {
    match mime {
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/png" => "png",
        "image/gif" => "gif",
        "audio/ogg" => "ogg",
        "video/mp4" => "mp4",
        _ => "bin",
    }
}

const KNOWN_EXTS: &[&str] = &["jpg", "webp", "png", "gif", "ogg", "mp4", "bin"];

/// Device-local identity of authenticated media content and its rendering metadata.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ScopedAttachmentKey([u8; 32]);

impl ScopedAttachmentKey {
    pub fn new(tag: GroupTag, desc: &AttachmentDescriptor) -> Self {
        let hash = Sha256::new()
            .chain_update(b"tycus/attachment-cache/v2")
            .chain_update(tag.0)
            .chain_update(desc.encode_body())
            .finalize();
        Self(hash.into())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn from_raw_for_test(raw: [u8; 32]) -> Self {
        Self(raw)
    }
}

impl std::fmt::Display for ScopedAttachmentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v2-{}", HEXLOWER.encode(&self.0))
    }
}

/// Sweep disposable decrypted/staging temp files under `data_dir` on startup
/// and Cold Lock (spec/vault.md §4.3), preserving only network-encrypted
/// resumable downloads (`media_cache/tmp/dl-v2-*.enc`). Symlinks are not
/// followed: when `media_cache` or `media_cache/tmp` is one, that part is skipped.
pub fn sweep_ephemeral_files(data_dir: &Path) {
    let cache_dir = data_dir.join("media_cache");
    let tmp_dir = cache_dir.join("tmp");
    if !is_symlink(&cache_dir)
        && !is_symlink(&tmp_dir)
        && let Ok(entries) = fs::read_dir(&tmp_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let raw = entry.file_name();
            let bytes = raw.as_encoded_bytes();
            let keep_download = bytes.starts_with(b"dl-v2-") && bytes.ends_with(b".enc");
            if entry.file_type().is_ok_and(|ft| !ft.is_dir()) && !keep_download {
                let _ = fs::remove_file(&p);
            }
        }
    }
    if let Ok(entries) = fs::read_dir(data_dir) {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with(".export-chat-") {
                let p = entry.path();
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    let _ = fs::remove_dir_all(&p);
                } else {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }
    // A restore the OS killed leaves its staging directory beside the
    // profiles (`profiles/.tycus-restore-*`); nothing else would remove it.
    if let Some(parent) = data_dir
        .parent()
        .filter(|p| !is_symlink(p) && p.file_name().is_some_and(|n| n == "profiles"))
        && let Ok(entries) = fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with(".tycus-restore-") && entry.file_type().is_ok_and(|ft| ft.is_dir())
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn create_private_tmp_file(path: &Path) -> Result<File> {
    let _ = fs::remove_file(path);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .with_context(|| format!("creating private file {}", path.display()))
}

/// Bounded LRU local cache of media files under `<data>/media_cache/`.
/// When `encrypted` is true (vault active), blobs are stored encrypted as
/// `v2-<digest>.enc` (`TYCUSMED` v1, mode `0600`, spec/vault.md §4.3) and
/// `media_key` is protected by an `RwLock` so Cold Lock waits for any
/// in-flight decrypt/export and zeroizes `K_media` before sweeping temp files.
pub struct MediaCache {
    blobs_dir: PathBuf,
    tmp_dir: PathBuf,
    max_bytes: u64,
    encrypted: bool,
    media_key: RwLock<Option<Zeroizing<[u8; 32]>>>,
    lock: Mutex<()>,
}

impl MediaCache {
    pub fn open(data_dir: &Path, max_bytes: u64) -> Result<Self> {
        Self::open_inner(data_dir, max_bytes, None)
    }

    pub fn open_encrypted(
        data_dir: &Path,
        max_bytes: u64,
        k_media: Zeroizing<[u8; 32]>,
    ) -> Result<Self> {
        Self::open_inner(data_dir, max_bytes, Some(k_media))
    }

    fn open_inner(
        data_dir: &Path,
        max_bytes: u64,
        media_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Self> {
        let root = data_dir.join("media_cache");
        let blobs_dir = root.join("blobs");
        let tmp_dir = root.join("tmp");
        for dir in [&root, &blobs_dir, &tmp_dir] {
            ensure!(
                !is_symlink(dir),
                "media cache directory {} is a symlink",
                dir.display()
            );
        }
        fs::create_dir_all(&blobs_dir)?;
        fs::create_dir_all(&tmp_dir)?;
        let encrypted = media_key.is_some();
        let cache = Self {
            blobs_dir,
            tmp_dir,
            max_bytes,
            encrypted,
            media_key: RwLock::new(media_key),
            lock: Mutex::new(()),
        };
        // Remove legacy unscoped files; in encrypted mode also remove any
        // leftover plaintext or `.enc.tmp` files so only `v2-*.enc` remain.
        for entry in fs::read_dir(&cache.blobs_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let raw = name.as_encoded_bytes();
            let keep = if encrypted {
                raw.starts_with(b"v2-") && raw.ends_with(b".enc")
            } else {
                raw.starts_with(b"v2-")
            };
            if !keep {
                fs::remove_file(entry.path())?;
            }
        }
        sweep_ephemeral_files(data_dir);
        cache.evict_lru(None)?;
        Ok(cache)
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Block until all in-flight encrypted cache reads/writes/exports finish,
    /// then drop and zeroize `K_media` (called during Cold Lock before temp sweep).
    pub fn lock_and_zeroize(&self) {
        let mut g = self.media_key.write().expect("media key");
        *g = None;
    }

    /// Execute `f` while holding a read guard on the single `K_media` holder so
    /// [`Self::lock_and_zeroize`] waits for any in-flight stream decryption to
    /// finish and zeroes the single copy cleanly.
    pub fn with_media_key<R>(&self, f: impl FnOnce(&[u8; 32]) -> Result<R>) -> Result<R> {
        let guard = self.media_key.read().expect("media key");
        let k_media = guard
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
        f(k_media)
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    pub fn upload_tmp_path(&self, tag_suffix: &str) -> PathBuf {
        self.tmp_dir.join(format!("up-{tag_suffix}.enc"))
    }

    pub fn download_tmp_path(&self, key: ScopedAttachmentKey) -> PathBuf {
        self.tmp_dir.join(format!("dl-{key}.enc"))
    }

    pub fn decrypt_tmp_path(&self, key: ScopedAttachmentKey) -> PathBuf {
        self.tmp_dir.join(format!("dec-{key}.tmp"))
    }

    pub fn playback_wav_path(&self, key: &str) -> PathBuf {
        self.tmp_dir.join(format!("play-{key}.wav"))
    }

    /// Return the path of cached blob `key`, if present.
    pub fn lookup(&self, key: ScopedAttachmentKey) -> Option<PathBuf> {
        let stem = key.to_string();
        if self.encrypted {
            let p = self.blobs_dir.join(format!("{stem}.enc"));
            return p.is_file().then_some(p);
        }
        for ext in KNOWN_EXTS {
            let p = self.blobs_dir.join(format!("{stem}.{ext}"));
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }

    /// Return the cached path and refresh its access timestamp for LRU.
    pub fn touch(&self, key: ScopedAttachmentKey) -> Option<PathBuf> {
        let p = self.lookup(key)?;
        touch_mtime(&p);
        Some(p)
    }

    /// Write `bytes` atomically into the cache (encrypted when a vault is
    /// active) and evict oldest entries if over cap.
    pub fn store_bytes(
        &self,
        key: ScopedAttachmentKey,
        mime: &str,
        bytes: &[u8],
    ) -> Result<PathBuf> {
        let key_guard = self.media_key.read().expect("media key");
        let _g = self.lock.lock().expect("cache lock");
        if self.encrypted {
            let k_media = key_guard
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
            let final_path = self.blobs_dir.join(format!("{key}.enc"));
            let stage = self.blobs_dir.join(format!("{key}.enc.tmp"));
            let _ = fs::remove_file(&stage);
            vault_media::encrypt_bytes_to_file(k_media, key.as_bytes(), mime, bytes, &stage)?;
            if let Err(e) = fs::rename(&stage, &final_path) {
                let _ = fs::remove_file(&stage);
                return Err(e.into());
            }
            touch_mtime(&final_path);
            self.evict_locked(Some(&final_path))?;
            return Ok(final_path);
        }
        let ext = ext_for_mime(mime);
        let final_path = self.blobs_dir.join(format!("{key}.{ext}"));
        let stage = self.tmp_dir.join(format!("dec-{key}.stage"));
        {
            let mut f = File::create(&stage)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        if let Err(e) = fs::rename(&stage, &final_path) {
            let _ = fs::remove_file(&stage);
            return Err(e.into());
        }
        touch_mtime(&final_path);
        self.evict_locked(Some(&final_path))?;
        Ok(final_path)
    }

    /// Stream-write `plaintext_len` bytes into the encrypted cache via `write_fn`
    /// without ever writing plaintext bytes to disk (spec/vault.md §4.3).
    pub fn store_encrypted_stream(
        &self,
        key: ScopedAttachmentKey,
        mime: &str,
        plaintext_len: u64,
        write_fn: impl FnOnce(&mut dyn std::io::Write) -> Result<()>,
    ) -> Result<PathBuf> {
        let key_guard = self.media_key.read().expect("media key");
        let _g = self.lock.lock().expect("cache lock");
        let k_media = key_guard
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("encrypted media cache is not active"))?;
        let final_path = self.blobs_dir.join(format!("{key}.enc"));
        let stage = self.blobs_dir.join(format!("{key}.enc.tmp"));
        let res = (|| -> Result<()> {
            let file = create_private_tmp_file(&stage)?;
            let mut writer = vault_media::MediaEncryptWriter::new(
                BufWriter::new(file),
                k_media,
                key.as_bytes(),
                mime,
                plaintext_len,
            )?;
            write_fn(&mut writer)?;
            let buf_writer = writer.finish()?;
            let file = buf_writer
                .into_inner()
                .map_err(|e| anyhow::anyhow!("flushing encrypted cache file: {}", e.error()))?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&stage);
            return Err(e);
        }
        if let Err(e) = fs::rename(&stage, &final_path) {
            let _ = fs::remove_file(&stage);
            return Err(e.into());
        }
        touch_mtime(&final_path);
        self.evict_locked(Some(&final_path))?;
        Ok(final_path)
    }

    /// Move an already-decrypted staged file into the cache and run LRU eviction
    /// (plaintext mode only; encrypted mode uses [`Self::store_encrypted_stream`]).
    pub fn store_staged(
        &self,
        key: ScopedAttachmentKey,
        mime: &str,
        staged: &Path,
    ) -> Result<PathBuf> {
        ensure!(
            !self.encrypted,
            "encrypted media cache must use store_encrypted_stream"
        );
        let _g = self.lock.lock().expect("cache lock");
        let ext = ext_for_mime(mime);
        let final_path = self.blobs_dir.join(format!("{key}.{ext}"));
        fs::rename(staged, &final_path)?;
        touch_mtime(&final_path);
        self.evict_locked(Some(&final_path))?;
        Ok(final_path)
    }

    /// Read a cached blob into memory (decrypting on the fly when encrypted).
    pub fn read_bytes(&self, key: ScopedAttachmentKey) -> Result<Vec<u8>> {
        let key_guard = self.media_key.read().expect("media key");
        let path = self
            .touch(key)
            .ok_or_else(|| anyhow::anyhow!("attachment is not cached locally"))?;
        if self.encrypted {
            let k_media = key_guard
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
            let (bytes, _mime) = vault_media::decrypt_file_all(&path, k_media, key.as_bytes())?;
            return Ok(bytes);
        }
        Ok(fs::read(&path)?)
    }

    /// Materialize a temporary decrypted file strictly for an explicit user
    /// Share / Save action (swept on startup and Cold Lock, spec/vault.md §4.3).
    pub fn export_temp_file(&self, key: ScopedAttachmentKey, mime: &str) -> Result<PathBuf> {
        let key_guard = self.media_key.read().expect("media key");
        let path = self
            .touch(key)
            .ok_or_else(|| anyhow::anyhow!("attachment is not cached locally"))?;
        if self.encrypted {
            let k_media = key_guard
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("vault is locked"))?;
            let ext = ext_for_mime(mime);
            let nonce: [u8; 8] = rand::random();
            let dst = self
                .tmp_dir
                .join(format!("share-{key}-{}.{ext}", HEXLOWER.encode(&nonce)));
            let res = (|| -> Result<()> {
                let mut f = BufWriter::new(create_private_tmp_file(&dst)?);
                let (src_file, hdr) = vault_media::open_and_validate(&path)?;
                vault_media::decrypt_open_range_to_writer(
                    src_file,
                    &hdr,
                    k_media,
                    key.as_bytes(),
                    0,
                    hdr.plaintext_len - 1,
                    &mut f,
                )?;
                f.flush()?;
                Ok(())
            })();
            if let Err(e) = res {
                let _ = fs::remove_file(&dst);
                return Err(e);
            }
            return Ok(dst);
        }
        Ok(path)
    }

    pub fn stats(&self) -> Result<MediaCacheStats> {
        let _g = self.lock.lock().expect("cache lock");
        let mut bytes = 0u64;
        let mut files = 0u32;
        for entry in fs::read_dir(&self.blobs_dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_file() {
                bytes += meta.len();
                files = files.saturating_add(1);
            }
        }
        Ok(MediaCacheStats {
            bytes,
            files,
            max_bytes: self.max_bytes,
        })
    }

    pub fn clear(&self) -> Result<()> {
        let _g = self.lock.lock().expect("cache lock");
        for entry in fs::read_dir(&self.blobs_dir)? {
            let entry = entry?;
            if entry.metadata()?.is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
        if let Ok(entries) = fs::read_dir(&self.tmp_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && (name.starts_with("play-")
                        || name.starts_with("share-")
                        || (name.starts_with("dl-v2-") && name.ends_with(".enc")))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    fn evict_lru(&self, keep: Option<&Path>) -> Result<()> {
        let _g = self.lock.lock().expect("cache lock");
        self.evict_locked(keep)
    }

    fn evict_locked(&self, keep: Option<&Path>) -> Result<()> {
        let mut entries: Vec<(u128, PathBuf, u64)> = Vec::new();
        let mut total = 0u64;
        for entry in fs::read_dir(&self.blobs_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = entry.metadata()?;
            if !meta.is_file() {
                continue;
            }
            let len = meta.len();
            total += len;
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            entries.push((mtime, path, len));
        }
        if total <= self.max_bytes {
            return Ok(());
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, path, len) in entries {
            if total <= self.max_bytes {
                break;
            }
            if keep.is_some_and(|k| k == path) {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
        Ok(())
    }
}

fn touch_mtime(path: &Path) {
    if let Ok(f) = fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Volatile in-memory transfer progress map for UI status polling.
#[derive(Default)]
pub struct TransferTracker {
    progress: Mutex<BTreeMap<ScopedAttachmentKey, MediaTransfer>>,
    // A daemon transfer is addressed by tag + ciphertext hash, regardless
    // of descriptor. Only one caller can own its paths and cancellation.
    active: Mutex<BTreeMap<(GroupTag, [u8; 32]), ScopedAttachmentKey>>,
    released: Condvar,
}

pub struct TransferGuard<'a> {
    tracker: &'a TransferTracker,
    daemon_key: (GroupTag, [u8; 32]),
}

impl Drop for TransferGuard<'_> {
    fn drop(&mut self) {
        let mut active = self.tracker.active.lock().expect("active transfers lock");
        if let Some(key) = active.remove(&self.daemon_key) {
            let mut progress = self.tracker.progress.lock().expect("transfers lock");
            if progress.get(&key).is_some_and(|t| {
                matches!(
                    t.state,
                    MediaTransferState::Uploading | MediaTransferState::Downloading
                )
            }) {
                progress.remove(&key);
            }
        }
        self.tracker.released.notify_all();
    }
}

impl TransferTracker {
    pub fn begin(
        &self,
        tag: GroupTag,
        blob_id: [u8; 32],
        key: ScopedAttachmentKey,
    ) -> Result<TransferGuard<'_>> {
        let daemon_key = (tag, blob_id);
        let mut active = self.active.lock().expect("active transfers lock");
        while let Some(owner) = active.get(&daemon_key) {
            ensure!(
                *owner == key,
                "another attachment is transferring this blob"
            );
            active = self.released.wait(active).expect("active transfers lock");
        }
        active.insert(daemon_key, key);
        Ok(TransferGuard {
            tracker: self,
            daemon_key,
        })
    }

    pub fn cancel_if_active(
        &self,
        tag: GroupTag,
        blob_id: [u8; 32],
        key: ScopedAttachmentKey,
        cancel: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let active = self.active.lock().expect("active transfers lock");
        if active.get(&(tag, blob_id)) == Some(&key) {
            cancel()?;
        }
        Ok(())
    }

    pub fn get(&self, key: ScopedAttachmentKey) -> MediaTransfer {
        self.progress
            .lock()
            .expect("transfers lock")
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set(&self, key: ScopedAttachmentKey, transfer: MediaTransfer) {
        self.progress
            .lock()
            .expect("transfers lock")
            .insert(key, transfer);
    }

    pub fn clear(&self, key: ScopedAttachmentKey) {
        self.progress.lock().expect("transfers lock").remove(&key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_descriptor() -> AttachmentDescriptor {
        AttachmentDescriptor {
            format: node::chat::ATTACHMENT_FORMAT_V1,
            media_kind: node::chat::MediaKind::Audio,
            mime: "audio/ogg".to_owned(),
            blob_id: [2; 32],
            key: [3; 32],
            plaintext_size: 10,
            ciphertext_size: 26,
            width: 0,
            height: 0,
            duration_ms: 300,
            preview: vec![1; 32],
            caption: "Voice".to_owned(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_refuses_symlinked_cache_directories() {
        let outside = tempfile::tempdir().unwrap();
        let kept = outside.path().join("legacy.bin");
        fs::write(&kept, b"not ours").unwrap();
        for name in ["blobs", "tmp"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("media_cache");
            fs::create_dir_all(&root).unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join(name)).unwrap();
            assert!(MediaCache::open(dir.path(), 250).is_err());
            assert!(kept.exists());
        }
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(outside.path().join("blobs")).unwrap();
        let nested = outside.path().join("blobs/legacy.bin");
        fs::write(&nested, b"not ours").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("media_cache")).unwrap();
        assert!(MediaCache::open(dir.path(), 250).is_err());
        assert!(nested.exists());
    }

    #[test]
    fn plaintext_and_temporary_paths_follow_the_authenticated_descriptor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let tag = GroupTag([1; 16]);
        let mut desc = test_descriptor();
        let key = ScopedAttachmentKey::new(tag, &desc);
        let other_chat = ScopedAttachmentKey::new(GroupTag([2; 16]), &desc);
        desc.caption.push('!');
        let other_caption = ScopedAttachmentKey::new(tag, &desc);
        desc.caption.pop();
        desc.key[0] ^= 1;
        let other_key = ScopedAttachmentKey::new(tag, &desc);

        let cache = MediaCache::open(dir.path(), 250)?;
        let cached = cache.store_bytes(key, "audio/ogg", b"audio")?;
        for different in [other_chat, other_caption, other_key] {
            assert!(cache.lookup(different).is_none());
            assert_ne!(
                cache.download_tmp_path(key),
                cache.download_tmp_path(different)
            );
            assert_ne!(
                cache.decrypt_tmp_path(key),
                cache.decrypt_tmp_path(different)
            );
        }
        let other = cache.store_bytes(other_chat, "audio/ogg", b"other")?;
        assert_ne!(playback_cache_key(&cached), playback_cache_key(&other));
        assert_ne!(
            playback_cache_key(Path::new("a/voice.ogg")),
            playback_cache_key(Path::new("b/voice.ogg"))
        );
        Ok(())
    }

    #[test]
    fn restart_discards_unscoped_cache_and_preserves_scoped_downloads() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = ScopedAttachmentKey::new(GroupTag([1; 16]), &test_descriptor());
        let cache = MediaCache::open(dir.path(), 250)?;
        let cached = cache.store_bytes(key, "audio/ogg", b"audio")?;
        let partial = cache.download_tmp_path(key);
        fs::write(&partial, b"partial")?;
        let legacy_id = HEXLOWER.encode(&test_descriptor().blob_id);
        let discard = [
            cache.blobs_dir.join(format!("{legacy_id}.ogg")),
            cache.tmp_dir.join(format!("dl-{legacy_id}.enc")),
            cache.tmp_dir.join(format!("play-{legacy_id}.wav")),
            cache.decrypt_tmp_path(key),
        ];
        for file in &discard {
            fs::write(file, b"old")?;
        }
        drop(cache);
        let reopened = MediaCache::open(dir.path(), 250)?;
        assert_eq!(reopened.lookup(key), Some(cached));
        assert_eq!(fs::read(partial)?, b"partial");
        assert!(discard.iter().all(|p| !p.exists()));
        assert_eq!(reopened.stats()?.files, 1);
        Ok(())
    }

    #[test]
    fn transfer_progress_and_cancellation_belong_to_the_descriptor() -> Result<()> {
        let tracker = TransferTracker::default();
        let tag = GroupTag([1; 16]);
        let desc = test_descriptor();
        let key = ScopedAttachmentKey::new(tag, &desc);
        let mut other = desc.clone();
        other.caption.push('!');
        let other = ScopedAttachmentKey::new(tag, &other);
        let guard = tracker.begin(tag, desc.blob_id, key)?;
        tracker.set(
            key,
            MediaTransfer {
                state: MediaTransferState::Downloading,
                ..Default::default()
            },
        );
        assert!(tracker.begin(tag, desc.blob_id, other).is_err());
        assert_eq!(tracker.get(other), MediaTransfer::default());
        let mut calls = 0;
        for owner in [other, key] {
            tracker.cancel_if_active(tag, desc.blob_id, owner, || {
                calls += 1;
                Ok(())
            })?;
        }
        assert_eq!(calls, 1);
        drop(guard);
        assert_eq!(tracker.get(key), MediaTransfer::default());
        let _next = tracker.begin(tag, desc.blob_id, other)?;
        Ok(())
    }

    #[test]
    fn prepare_photo_downscales_strips_exif_and_generates_thumbhash() {
        let dir = tempfile::tempdir().unwrap();
        // Create a 2400x1200 gradient PNG (exceeds 2048 px longest edge).
        let mut img = image::RgbaImage::new(2400, 1200);
        for y in 0..1200u32 {
            for x in 0..2400u32 {
                img.put_pixel(
                    x,
                    y,
                    image::Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255]),
                );
            }
        }
        let src = dir.path().join("big.png");
        img.save(&src).unwrap();

        let out = prepare_photo(&src).unwrap();
        assert_eq!(out.mime, "image/jpeg");
        assert_eq!((out.width, out.height), (2048, 1024));
        assert!(!out.bytes.is_empty() && out.bytes.len() <= PHOTO_MAX_BYTES);
        assert!(
            !out.thumbhash.is_empty() && out.thumbhash.len() <= 64,
            "thumbhash len = {}",
            out.thumbhash.len()
        );
        // Encoded JPEG must not contain an EXIF APP1 header ("Exif\0\0").
        assert!(
            !out.bytes.windows(6).any(|w| w == b"Exif\0\0"),
            "output JPEG must have EXIF stripped"
        );
    }

    #[test]
    fn media_cache_lru_evicts_oldest_and_respects_touch() {
        let dir = tempfile::tempdir().unwrap();
        let cache = MediaCache::open(dir.path(), 250).unwrap();

        let p1 = cache
            .store_bytes(ScopedAttachmentKey([1; 32]), "image/jpeg", &[1u8; 100])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        let p2 = cache
            .store_bytes(ScopedAttachmentKey([2; 32]), "image/jpeg", &[2u8; 100])
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));

        // Touch `aa` so `bb` becomes the least recently used.
        assert_eq!(cache.touch(ScopedAttachmentKey([1; 32])), Some(p1.clone()));
        std::thread::sleep(std::time::Duration::from_millis(15));

        // Storing `cc` (100 B) pushes total to 300 > 250 -> evicts `bb`, keeps `aa` and `cc`.
        let p3 = cache
            .store_bytes(ScopedAttachmentKey([3; 32]), "image/jpeg", &[3u8; 100])
            .unwrap();
        assert!(p1.is_file(), "touched entry must stay");
        assert!(!p2.exists(), "oldest entry must be evicted");
        assert!(p3.is_file(), "new entry must stay");

        let st = cache.stats().unwrap();
        assert_eq!((st.files, st.bytes, st.max_bytes), (2, 200, 250));

        cache.clear().unwrap();
        let st = cache.stats().unwrap();
        assert_eq!((st.files, st.bytes), (0, 0));
    }

    #[test]
    fn auto_download_policy_defaults_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_auto_download(dir.path()), AutoDownloadPolicy::AnyIp);
        for p in [
            AutoDownloadPolicy::WifiOnly,
            AutoDownloadPolicy::Manual,
            AutoDownloadPolicy::AnyIp,
        ] {
            save_auto_download(dir.path(), p).unwrap();
            assert_eq!(load_auto_download(dir.path()), p);
        }
    }

    fn write_test_wav_with_metadata(
        path: &Path,
        samples: &[f32],
        sample_rate: u32,
        channels: u16,
        metadata_tag: Option<&[u8]>,
    ) {
        let mut chunks = Vec::<u8>::new();
        // fmt chunk
        let byte_rate = sample_rate * u32::from(channels) * 2;
        let block_align = channels * 2;
        chunks.extend_from_slice(b"fmt ");
        chunks.extend_from_slice(&16u32.to_le_bytes());
        chunks.extend_from_slice(&1u16.to_le_bytes());
        chunks.extend_from_slice(&channels.to_le_bytes());
        chunks.extend_from_slice(&sample_rate.to_le_bytes());
        chunks.extend_from_slice(&byte_rate.to_le_bytes());
        chunks.extend_from_slice(&block_align.to_le_bytes());
        chunks.extend_from_slice(&16u16.to_le_bytes());

        if let Some(meta) = metadata_tag {
            chunks.extend_from_slice(b"LIST");
            chunks.extend_from_slice(&(meta.len() as u32).to_le_bytes());
            chunks.extend_from_slice(meta);
            if meta.len() % 2 == 1 {
                chunks.push(0);
            }
        }

        let data_bytes = (samples.len() * 2) as u32;
        chunks.extend_from_slice(b"data");
        chunks.extend_from_slice(&data_bytes.to_le_bytes());
        for &s in samples {
            let pcm = (s.clamp(-1.0, 1.0) * 32767.0).round() as i16;
            chunks.extend_from_slice(&pcm.to_le_bytes());
        }

        let mut riff = Vec::with_capacity(12 + chunks.len());
        riff.extend_from_slice(b"RIFF");
        riff.extend_from_slice(&((4 + chunks.len()) as u32).to_le_bytes());
        riff.extend_from_slice(b"WAVE");
        riff.extend_from_slice(&chunks);
        fs::write(path, riff).unwrap();
    }

    #[test]
    fn prepare_voice_note_encodes_ogg_opus_strips_metadata_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("voice.wav");
        // 1.5 s at 24 kHz mono (exercises resampling to 48 kHz too): quiet first half, loud second half.
        let sr = 24_000u32;
        let total = (sr as usize) * 3 / 2;
        let mut samples = Vec::with_capacity(total);
        for i in 0..total {
            let t = i as f32 / sr as f32;
            let amp = if i < total / 2 { 0.08 } else { 0.65 };
            samples.push(amp * (2.0 * PI * 440.0 * t).sin());
        }
        let secret_meta = b"INFOsecret-device-serial-9999";
        write_test_wav_with_metadata(&src, &samples, sr, 1, Some(secret_meta));

        let out = prepare_voice_note(&src).unwrap();
        assert_eq!(out.mime, "audio/ogg");
        assert!(
            (1450..=1550).contains(&out.duration_ms),
            "dur={}",
            out.duration_ms
        );
        assert_eq!(out.waveform.len(), VOICE_WAVEFORM_BARS);
        assert!(out.bytes.starts_with(b"OggS"));
        assert!(out.bytes.windows(8).any(|w| w == b"OpusHead"));
        assert!(out.bytes.windows(8).any(|w| w == b"OpusTags"));
        assert!(
            !out.bytes
                .windows(secret_meta.len())
                .any(|w| w == secret_meta),
            "Ogg/Opus output must strip source WAV metadata"
        );
        // 1.5 s at ~24 kbps should be roughly 4–8 KB, well below 2 MiB.
        assert!(out.bytes.len() > 500 && out.bytes.len() < 32_768);

        let first_avg: u32 = out.waveform[..16]
            .iter()
            .map(|&b| u32::from(b))
            .sum::<u32>()
            / 16;
        let second_avg: u32 = out.waveform[16..]
            .iter()
            .map(|&b| u32::from(b))
            .sum::<u32>()
            / 16;
        assert!(
            second_avg > first_avg + 60,
            "loud half ({second_avg}) should exceed quiet half ({first_avg})"
        );

        // Round-trip decode back to WAV for iOS playback.
        let ogg_path = dir.path().join("voice.ogg");
        let wav_path = dir.path().join("decoded.wav");
        fs::write(&ogg_path, &out.bytes).unwrap();
        decode_ogg_opus_to_wav(&ogg_path, &wav_path).unwrap();

        let decoded_raw = fs::read(&wav_path).unwrap();
        let (decoded_pcm, decoded_sr) = parse_wav_mono(&decoded_raw).unwrap();
        assert_eq!(decoded_sr, VOICE_SAMPLE_RATE);
        let decoded_ms = (decoded_pcm.len() as u64 * 1000) / u64::from(decoded_sr);
        assert!(
            (1400..=1600).contains(&decoded_ms),
            "decoded duration {decoded_ms} ms should match ~1500 ms"
        );
        let peak = decoded_pcm.iter().fold(0.0f32, |m, &s| m.max(s.abs()));
        assert!(
            peak > 0.2,
            "decoded audio should retain signal energy (peak={peak})"
        );
    }

    #[test]
    fn prepare_voice_note_rejects_too_short_and_too_long() {
        let dir = tempfile::tempdir().unwrap();
        let short_path = dir.path().join("short.wav");
        write_test_wav_with_metadata(&short_path, &[0.1f32; 1600], 16_000, 1, None); // 100 ms
        assert!(prepare_voice_note(&short_path).is_err());

        let long_path = dir.path().join("long.wav");
        // 301 s at 8 kHz = 2,408,000 samples (~4.8 MB WAV)
        let long_samples = vec![0.0f32; 8_000 * 301];
        write_test_wav_with_metadata(&long_path, &long_samples, 8_000, 1, None);
        assert!(prepare_voice_note(&long_path).is_err());
    }

    #[test]
    fn compute_waveform_peaks_handles_silence_and_ramp() {
        assert_eq!(compute_waveform_peaks(&[0.0f32; 1024], 32), vec![0u8; 32]);
        let ramp: Vec<f32> = (0..3200).map(|i| (i as f32) / 3200.0).collect();
        let bars = compute_waveform_peaks(&ramp, 32);
        assert_eq!(bars.len(), 32);
        assert!(bars[0] < bars[15] && bars[15] < bars[31]);
        assert_eq!(bars[31], 255);
    }

    fn minimal_mp4_bytes(extra_bytes: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + extra_bytes);
        out.extend_from_slice(&20u32.to_be_bytes());
        out.extend_from_slice(b"ftyp");
        out.extend_from_slice(b"isom");
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"isom");
        if extra_bytes > 0 {
            out.extend_from_slice(&((8 + extra_bytes) as u32).to_be_bytes());
            out.extend_from_slice(b"mdat");
            out.resize(out.len() + extra_bytes, 0xAB);
        }
        out
    }

    #[test]
    fn prepare_video_validates_mp4_and_generates_poster_thumbhash() {
        let dir = tempfile::tempdir().unwrap();
        let vid = dir.path().join("clip.mp4");
        fs::write(&vid, minimal_mp4_bytes(1024)).unwrap();

        let poster = dir.path().join("poster.png");
        let img = image::RgbaImage::from_pixel(320, 180, image::Rgba([40, 120, 200, 255]));
        img.save(&poster).unwrap();

        let out = prepare_video(&vid, Some(&poster), 1280, 720, 8_400).unwrap();
        assert_eq!(out.mime, "video/mp4");
        assert_eq!((out.width, out.height, out.duration_ms), (1280, 720, 8_400));
        assert!(
            !out.thumbhash.is_empty() && out.thumbhash.len() <= 64,
            "thumbhash len = {}",
            out.thumbhash.len()
        );

        // Falls back to poster dimensions when caller passes 0x0.
        let fallback = prepare_video(&vid, Some(&poster), 0, 0, 1_000).unwrap();
        assert_eq!((fallback.width, fallback.height), (320, 180));

        // Works without a poster (empty preview).
        let no_poster = prepare_video(&vid, None, 640, 360, 2_000).unwrap();
        assert!(no_poster.thumbhash.is_empty());
    }

    #[test]
    fn prepare_video_rejects_invalid_and_oversize_files() {
        let dir = tempfile::tempdir().unwrap();

        let empty = dir.path().join("empty.mp4");
        fs::write(&empty, b"").unwrap();
        assert!(prepare_video(&empty, None, 640, 360, 1000).is_err());

        let bogus = dir.path().join("not_mp4.mp4");
        fs::write(&bogus, b"not an mp4 container at all").unwrap();
        assert!(prepare_video(&bogus, None, 640, 360, 1000).is_err());

        let bad_box = dir.path().join("bad_box.mp4");
        let mut bytes = vec![0u8; 20];
        bytes[0..4].copy_from_slice(&999u32.to_be_bytes());
        bytes[4..8].copy_from_slice(b"ftyp");
        fs::write(&bad_box, &bytes).unwrap();
        assert!(prepare_video(&bad_box, None, 640, 360, 1000).is_err());

        // Sparse-ish 25 MiB + 1 byte file exceeds VIDEO_MAX_BYTES.
        let huge = dir.path().join("huge.mp4");
        let f = File::create(&huge).unwrap();
        f.set_len((VIDEO_MAX_BYTES as u64) + 1).unwrap();
        assert!(prepare_video(&huge, None, 1280, 720, 60_000).is_err());
    }

    #[test]
    fn media_cache_publishes_staged_files_and_evicts_lru() {
        let dir = tempfile::tempdir().unwrap();
        let cache = MediaCache::open(dir.path(), 250).unwrap();
        let src1 = dir.path().join("v1.mp4");
        let src2 = dir.path().join("v2.mp4");
        let src3 = dir.path().join("v3.mp4");
        fs::write(&src1, vec![1u8; 100]).unwrap();
        fs::write(&src2, vec![2u8; 100]).unwrap();
        fs::write(&src3, vec![3u8; 100]).unwrap();

        let p1 = cache
            .store_staged(ScopedAttachmentKey([1; 32]), "video/mp4", &src1)
            .unwrap();
        assert!(p1.to_string_lossy().ends_with(".mp4"));
        std::thread::sleep(std::time::Duration::from_millis(15));
        let p2 = cache
            .store_staged(ScopedAttachmentKey([2; 32]), "video/mp4", &src2)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        let p3 = cache
            .store_staged(ScopedAttachmentKey([3; 32]), "video/mp4", &src3)
            .unwrap();

        assert!(!p1.exists(), "oldest entry evicted");
        assert!(p2.is_file());
        assert!(p3.is_file());
        assert_eq!(fs::read(&p3).unwrap(), vec![3u8; 100]);
    }

    fn encoded(w: u32, h: u32, format: image::ImageFormat) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        image::RgbImage::new(w, h)
            .write_to(&mut out, format)
            .unwrap();
        out.into_inner()
    }

    /// The size of a JPEG, as this crate reads it.
    fn jpeg_size(bytes: &[u8]) -> (u32, u32) {
        JpegDecoder::new(Cursor::new(bytes)).unwrap().dimensions()
    }

    #[test]
    fn a_received_photo_is_our_own_jpeg_within_the_sender_limit() {
        use image::ImageFormat::{Bmp, Gif, Jpeg, Png, WebP};
        // What a sender makes keeps its size.
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("wide.png");
        fs::write(&src, encoded(2400, 1200, Png)).unwrap();
        let sent = prepare_photo(&src).unwrap();
        let out = reencode_received_photo(&sent.bytes).unwrap();
        assert_eq!(jpeg_size(&out), (2048, 1024));

        // The largest taken, scaled down.
        let out = reencode_received_photo(&encoded(4096, 4096, Jpeg)).unwrap();
        assert_eq!(jpeg_size(&out), (2048, 2048));

        // A side over the limit, however few pixels it holds.
        for (w, h) in [(4097, 8), (8, 4097)] {
            let err = reencode_received_photo(&encoded(w, h, Jpeg)).unwrap_err();
            assert!(format!("{err:#}").contains("decode limits"), "{err:#}");
        }

        // No other format, though this crate reads them all.
        for format in [Png, Gif, WebP, Bmp] {
            let err = reencode_received_photo(&encoded(8, 8, format)).unwrap_err();
            assert!(
                format!("{err:#}").contains("not a JPEG"),
                "{format:?}: {err:#}"
            );
        }
        reencode_received_photo(&[]).unwrap_err();
    }

    #[test]
    fn a_received_photo_of_too_many_markers_or_scans_is_refused() {
        let photo = encoded(16, 16, image::ImageFormat::Jpeg);
        // Empty segments after the start of the image: comments, and stray
        // restart markers, which the decoder skips by a length as well.
        for marker in [0xfe, 0xd0] {
            let padded = |n: usize| {
                let segments = [0xff, marker, 0x00, 0x02].repeat(n);
                [&photo[..2], &segments, &photo[2..]].concat()
            };
            reencode_received_photo(&padded(RECEIVED_PHOTO_MAX_MARKERS - 100)).unwrap();
            let err = reencode_received_photo(&padded(RECEIVED_PHOTO_MAX_MARKERS)).unwrap_err();
            assert!(format!("{err:#}").contains("too many"), "{err:#}");
        }
        // Scans, here in a comment: the count doesn't parse.
        let with_scans = |n: usize| {
            let mut comment = vec![0xff, 0xfe, 0x00, 2 * n as u8 + 2];
            comment.extend([0xff, 0xda].repeat(n));
            [&photo[..2], &comment, &photo[2..]].concat()
        };
        reencode_received_photo(&with_scans(RECEIVED_PHOTO_MAX_SCANS - 1)).unwrap();
        let err = reencode_received_photo(&with_scans(RECEIVED_PHOTO_MAX_SCANS)).unwrap_err();
        assert!(format!("{err:#}").contains("too many"), "{err:#}");
    }

    /// One file, two sizes: this crate skips the bytes after a stray restart
    /// marker by their length, where a parser that takes the marker as bare
    /// reads a 32,000 x 32,000 frame header in them. What the app gets has
    /// the size read here, and none of those bytes.
    #[test]
    fn a_received_photo_with_a_hidden_frame_header_loses_it() {
        let hidden = [
            0xff, 0xc2, 0x00, 0x0b, 0x08, 0x7d, 0x00, 0x7d, 0x00, 0x01, 0x01, 0x11, 0x00,
        ];
        let mut file = vec![0xff, 0xd8, 0xff, 0xd0, 0x00, hidden.len() as u8 + 2];
        file.extend_from_slice(&hidden);
        file.extend_from_slice(&encoded(16, 16, image::ImageFormat::Jpeg)[2..]);

        let out = reencode_received_photo(&file).unwrap();
        assert_eq!(jpeg_size(&out), (16, 16));
        assert!(!out.windows(hidden.len()).any(|w| w == hidden));
    }

    #[test]
    fn prepare_photo_rejects_pixel_bomb_dimensions() {
        let dir = tempfile::tempdir().unwrap();
        let make_bmp = |w: i32, h: i32| {
            let mut bmp = vec![0u8; 58];
            bmp[0..2].copy_from_slice(b"BM");
            bmp[2..6].copy_from_slice(&58u32.to_le_bytes());
            bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
            bmp[14..18].copy_from_slice(&40u32.to_le_bytes()); // BITMAPINFOHEADER
            bmp[18..22].copy_from_slice(&w.to_le_bytes());
            bmp[22..26].copy_from_slice(&h.to_le_bytes());
            bmp[26..28].copy_from_slice(&1u16.to_le_bytes()); // planes
            bmp[28..30].copy_from_slice(&24u16.to_le_bytes()); // bpp
            bmp
        };
        // A 58-byte file whose header claims 16,000 x 16,000 pixels: about
        // 732 MiB decoded, over the 512 MiB budget.
        let over_mem = dir.path().join("bomb_mem.bmp");
        fs::write(&over_mem, make_bmp(16_000, 16_000)).unwrap();
        let err = prepare_photo(&over_mem)
            .err()
            .expect("over-memory BMP must be rejected");
        assert!(
            format!("{err:#}").to_lowercase().contains("limit"),
            "unexpected error for over-memory BMP: {err:#}"
        );
    }

    #[test]
    fn media_cache_clear_sweeps_partial_downloads() {
        let dir = tempfile::tempdir().unwrap();
        let cache = MediaCache::open(dir.path(), 1024).unwrap();
        let partial = cache.tmp_dir.join("dl-v2-deadbeef.enc");
        fs::write(&partial, b"partial-ciphertext").unwrap();
        assert!(partial.is_file());

        cache.clear().unwrap();
        assert!(
            !partial.exists(),
            "MediaCache::clear must remove partial dl-v2-*.enc files"
        );
    }
}
