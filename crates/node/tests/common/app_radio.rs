//! Playing the application of a node embedded in the test's process
//! (spec/app.md §8): carrying a `lora app` interface's RNode bytes to an
//! RNode, both ways: a fake RNode of the testkit's medium
//! (`node_testkit::Air`, [`carry`]) or a real one on a serial port
//! ([`carry_serial`]), as a phone's Bluetooth or USB link carries them.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use node::config::InterfaceId;
use node::daemon::Embedded;

/// How long a read of the RNode's connection waits before the carrier
/// looks again whether the node's stream ended.
const POLL: Duration = Duration::from_millis(100);

/// The application's side of one interface's RNode ([`carry`]).
pub struct Carrier {
    stop: Arc<AtomicBool>,
    sf: Arc<AtomicU8>,
}

impl Carrier {
    /// Stop attaching once the stream now carried ends (before the
    /// interface is removed, as the application detaches first).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// The spreading factor the node last set the RNode to (0: none yet).
    pub fn sf(&self) -> u8 {
        self.sf.load(Ordering::Relaxed)
    }
}

/// One connection to an RNode: what it sends, what it is sent.
type Conn = (Box<dyn Read + Send>, Box<dyn Write + Send>);

/// Attach a stream to `iface` of `node` and carry it to the fake RNode
/// at `rnode`, both ways; when the node ends it, close the connection and
/// attach again, as the app does after a reconnect, until stopped or the
/// interface is gone.
pub fn carry(node: Embedded, iface: &str, rnode: PathBuf) -> Carrier {
    carry_with(node, iface, move || {
        let sock = UnixStream::connect(&rnode).unwrap();
        sock.set_read_timeout(Some(POLL)).unwrap();
        (Box::new(sock.try_clone().unwrap()), Box::new(sock))
    })
}

/// [`carry`], to the real RNode on serial port `path`.
pub fn carry_serial(node: Embedded, iface: &str, path: String) -> Carrier {
    carry_with(node, iface, move || {
        let port = serialport::new(&path, 115_200)
            .timeout(POLL)
            .open()
            .unwrap_or_else(|e| panic!("opening {path}: {e}"));
        (Box::new(port.try_clone().unwrap()), Box::new(port))
    })
}

/// [`carry`], to the RNode each call of `open` connects to: a connection
/// is closed once the node ends its stream.
fn carry_with(node: Embedded, iface: &str, open: impl Fn() -> Conn + Send + 'static) -> Carrier {
    let iface = InterfaceId::new(iface).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let sf = Arc::new(AtomicU8::new(0));
    let c = Carrier {
        stop: stop.clone(),
        sf: sf.clone(),
    };
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            let Ok((mut to_node, mut from_node)) = node.attach_radio(&iface) else {
                return;
            };
            let (mut rnode_in, mut out) = open();
            // The RNode to the node, until either's end.
            let ended = Arc::new(AtomicBool::new(false));
            let done = ended.clone();
            let inbound = std::thread::spawn(move || {
                let mut buf = [0; 1024];
                while !done.load(Ordering::Relaxed) {
                    match rnode_in.read(&mut buf) {
                        Ok(0) => return,
                        Ok(n) => {
                            if to_node.write_all(&buf[..n]).is_err() {
                                return;
                            }
                        }
                        Err(e)
                            if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {}
                        Err(_) => return,
                    }
                }
            });
            let mut buf = [0; 1024];
            let mut decoder = rnode::kiss::Decoder::default();
            let mut frames = Vec::new();
            loop {
                match from_node.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        decoder.push(&buf[..n], &mut frames);
                        for f in frames.drain(..).flatten() {
                            if f.cmd == rnode::protocol::cmd::SF
                                && let Some(v) = f.payload.first()
                            {
                                sf.store(*v, Ordering::Relaxed);
                            }
                        }
                        if out.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
            // The node ended it: close the connection (the inbound half
            // stops at its next poll and lets it go).
            ended.store(true, Ordering::Relaxed);
            drop(out);
            let _ = inbound.join();
        }
    });
    c
}
