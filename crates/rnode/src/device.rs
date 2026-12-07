//! An RNode over a byte stream: detection, verified configuration,
//! transmit and receive. The stream is a serial port (USB CDC,
//! [`Rnode::open`]) or one the embedding application carries
//! ([`Rnode::open_stream`]).
//!
//! A reader thread runs the sans-IO [`Session`] over the stream and hands
//! items to the caller through a channel. Calls that wait for particular
//! replies (detection, configuration) queue everything else they see, so
//! [`Rnode::recv`] returns the intervening items in arrival order. A
//! handshake fails if it would need to retain more than 128 items. Once
//! configured, [`Rnode::split`] gives the channel ([`Receiver`]) and the
//! writer ([`Transmitter`]) to different threads, so
//! a receiver can block without holding up a send.
//!
//! A device that fails is not repaired in place:
//! - after any failed write, nothing more is written to it. The firmware
//!   transmits whatever part of a data frame it has received as soon as
//!   the next frame boundary arrives, so writing again could put a
//!   truncated packet on air;
//! - after a failed configuration, it refuses `configure` and `send`,
//!   because echoes still in flight could be mistaken for the next
//!   attempt's.
//!
//! Reopen it (or power-cycle it) instead.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
#[cfg(feature = "serial")]
use serialport::ClearBuffer;

use crate::protocol::{Command, Event, Incoming, MIN_FIRMWARE, MTU, RadioConfig, Session};

/// The firmware may tune slightly off the requested frequency (synthesizer
/// step); RNS accepts an echo within this many hertz.
pub const FREQUENCY_TOLERANCE_HZ: u32 = 100;

/// How often the reader thread checks whether it should stop: a stream's
/// reader must return within this long (see [`Rnode::open_stream`]).
pub const READ_POLL: Duration = Duration::from_millis(50);

/// Maximum decoded items waiting between the reader thread and its caller.
const READER_QUEUE_CAPACITY: usize = 128;

/// How long a write waits for the port to become writable. This is not a
/// bound on the write: serialport then does a blocking `write(2)`, which
/// waits until the kernel has taken every byte. That is immediate unless
/// the device stops taking USB transfers while staying enumerated; then a
/// write, and so `send`, `close` or drop, can block indefinitely. Known
/// limit, to be removed when the daemon moves this I/O to async with
/// deadlines.
#[cfg(feature = "serial")]
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// What the device reported when detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub firmware: (u8, u8),
    pub platform: u8,
    pub mcu: u8,
}

/// The settings the device confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configured {
    pub requested: RadioConfig,
    /// The frequency the device reports it tuned to.
    pub frequency_hz: u32,
}

/// Where the waiting logic gets device items from: the reader thread's
/// channel, or a script in tests. `Ok(None)` means the deadline passed.
trait Source {
    fn next(&mut self, deadline: Instant) -> Result<Option<Incoming>>;
}

struct Channel<'a>(&'a mpsc::Receiver<std::io::Result<Incoming>>);

impl Source for Channel<'_> {
    fn next(&mut self, deadline: Instant) -> Result<Option<Incoming>> {
        let wait = deadline.saturating_duration_since(Instant::now());
        match self.0.recv_timeout(wait) {
            Ok(Ok(item)) => Ok(Some(item)),
            Ok(Err(e)) => Err(e).context("reading"),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => bail!("reader stopped"),
        }
    }
}

/// How often `await_detect` re-queries missing detection replies before
/// the overall timeout. Over BLE NUS, the RNode's initial 4-reply burst
/// can overflow the peripheral's notification buffer and drop the last
/// reply (`QueryMcu`); re-querying only what is missing recovers in
/// ~0.5 s instead of burning the 5 s open timeout + retry backoff.
const DETECT_RETRY: Duration = Duration::from_millis(500);

/// Maximum number of intervening items retained across detection and configuration.
const MAX_PENDING: usize = 128;

fn retain_pending(pending: &mut VecDeque<Incoming>, item: Incoming) -> Result<()> {
    ensure!(
        pending.len() < MAX_PENDING,
        "too many pending items during RNode startup"
    );
    pending.push_back(item);
    Ok(())
}

/// Wait for the replies to the detection queries, re-sending any still
/// missing every [`DETECT_RETRY`] until `deadline`. Everything else seen
/// meanwhile is appended to `pending`.
fn await_detect(
    src: &mut impl Source,
    pending: &mut VecDeque<Incoming>,
    deadline: Instant,
    mut query: impl FnMut(&[Command]) -> Result<()>,
) -> Result<DeviceInfo> {
    let mut detected = false;
    let mut firmware: Option<(u8, u8)> = None;
    let (mut platform, mut mcu) = (None, None);
    let mut next_retry = Instant::now() + DETECT_RETRY;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let (true, Some(firmware), Some(platform), Some(mcu)) =
            (detected, firmware, platform, mcu)
        {
            ensure!(
                firmware >= MIN_FIRMWARE,
                "firmware {}.{} is older than the required {}.{}",
                firmware.0,
                firmware.1,
                MIN_FIRMWARE.0,
                MIN_FIRMWARE.1
            );
            return Ok(DeviceInfo {
                firmware,
                platform,
                mcu,
            });
        }
        if now >= next_retry {
            let mut missing = Vec::with_capacity(4);
            if !detected {
                missing.push(Command::Detect);
            }
            if firmware.is_none() {
                missing.push(Command::QueryFirmware);
            }
            if platform.is_none() {
                missing.push(Command::QueryPlatform);
            }
            if mcu.is_none() {
                missing.push(Command::QueryMcu);
            }
            query(&missing)?;
            next_retry = Instant::now() + DETECT_RETRY;
            continue;
        }
        let step = next_retry.min(deadline);
        let Some(item) = src.next(step)? else {
            if step == deadline {
                break;
            }
            continue;
        };
        match item {
            Incoming::Event(Event::Detected) => detected = true,
            Incoming::Event(Event::Firmware { major, minor }) => firmware = Some((major, minor)),
            Incoming::Event(Event::Platform(p)) => platform = Some(p),
            Incoming::Event(Event::Mcu(m)) => mcu = Some(m),
            Incoming::Event(Event::Error(e)) => bail!("device error {e:?} during detection"),
            Incoming::Malformed(e) => bail!("during detection: {e}"),
            other => retain_pending(pending, other)?,
        }
    }
    bail!(
        "no RNode answered in time (detect {detected}, firmware {}, platform {}, mcu {})",
        firmware.is_some(),
        platform.is_some(),
        mcu.is_some()
    )
}

/// Wait for the echoes of `cfg` and of switching the radio on, and check
/// them. Everything else seen meanwhile is appended to `pending`.
fn await_echoes(
    cfg: &RadioConfig,
    src: &mut impl Source,
    pending: &mut VecDeque<Incoming>,
    deadline: Instant,
) -> Result<Configured> {
    let (mut freq, mut bw, mut txp, mut sf, mut cr, mut state) =
        (None, None, None, None, None, None);
    while Instant::now() < deadline {
        if let (Some(freq), Some(bw), Some(txp), Some(sf), Some(cr), Some(state)) =
            (freq, bw, txp, sf, cr, state)
        {
            let mut wrong = Vec::new();
            if cfg.frequency_hz.abs_diff(freq) > FREQUENCY_TOLERANCE_HZ {
                wrong.push(format!("frequency {freq} Hz (asked {})", cfg.frequency_hz));
            }
            if bw != cfg.bandwidth_hz {
                wrong.push(format!("bandwidth {bw} Hz (asked {})", cfg.bandwidth_hz));
            }
            if txp != cfg.tx_power_dbm {
                wrong.push(format!("TX power {txp} dBm (asked {})", cfg.tx_power_dbm));
            }
            if sf != cfg.spreading_factor {
                wrong.push(format!("SF {sf} (asked {})", cfg.spreading_factor));
            }
            if cr != cfg.coding_rate {
                wrong.push(format!("coding rate {cr} (asked {})", cfg.coding_rate));
            }
            if state != 1 {
                wrong.push(format!("radio state {state} (asked on)"));
            }
            ensure!(
                wrong.is_empty(),
                "device applied different settings: {}",
                wrong.join(", ")
            );
            return Ok(Configured {
                requested: *cfg,
                frequency_hz: freq,
            });
        }
        let Some(item) = src.next(deadline)? else {
            break;
        };
        match item {
            Incoming::Event(Event::Frequency(v)) => freq = Some(v),
            Incoming::Event(Event::Bandwidth(v)) => bw = Some(v),
            Incoming::Event(Event::TxPower(v)) => txp = Some(v),
            Incoming::Event(Event::SpreadingFactor(v)) => sf = Some(v),
            Incoming::Event(Event::CodingRate(v)) => cr = Some(v),
            Incoming::Event(Event::RadioState(v)) => state = Some(v),
            Incoming::Event(Event::Error(e)) => bail!("device error {e:?} while configuring"),
            Incoming::Malformed(e) => bail!("while configuring: {e}"),
            other => retain_pending(pending, other)?,
        }
    }
    bail!("device did not confirm every setting in time")
}

/// An open RNode: its [`Transmitter`] and its [`Receiver`], which
/// [`Rnode::split`] separates, so that one thread can wait for what the
/// device sends while another writes to it.
pub struct Rnode {
    tx: Transmitter,
    rx: Receiver,
}

/// What writes to an RNode ([`Transmitter::send`]), and closes it: closing
/// or dropping it shuts the device down and stops its reader thread, after
/// which its [`Receiver`] reports the reader stopped.
pub struct Transmitter {
    /// The serial path, or the name given to [`Rnode::open_stream`].
    name: String,
    writer: Box<dyn Write + Send>,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    info: DeviceInfo,
    /// The device answered as an RNode: only then is anything written at
    /// shutdown.
    detected: bool,
    /// A write failed: nothing more may be written.
    write_failed: bool,
    /// Why `configure` and `send` are refused, if they are.
    unusable: Option<String>,
    closed: bool,
}

/// What an RNode sends, as its reader thread decoded it.
pub struct Receiver {
    /// The serial path, or the name given to [`Rnode::open_stream`].
    name: String,
    rx: mpsc::Receiver<std::io::Result<Incoming>>,
    /// Items seen while waiting for something else, in arrival order.
    pending: VecDeque<Incoming>,
}

impl Rnode {
    /// Open `path` exclusively and detect an RNode on it.
    #[cfg(feature = "serial")]
    pub fn open(path: &str, timeout: Duration) -> Result<Self> {
        let port = serialport::new(path, 115_200)
            .timeout(WRITE_TIMEOUT)
            .open()
            .with_context(|| format!("opening {path}"))?;
        port.clear(ClearBuffer::Input)?;
        let mut read_port = port.try_clone()?;
        read_port.set_timeout(READ_POLL)?;
        // serialport keeps the stream contract: a read with nothing to read
        // is `TimedOut` (posix: poll() timed out; Windows: ReadFile returned
        // no bytes), never `Ok(0)`. When the device goes away (a USB
        // unplug), the tty is hung up: poll() reports POLLHUP and serialport
        // returns `BrokenPipe` without reading, so a lost port ends the
        // reader with an error. (A read of a hung-up tty would return 0,
        // which the reader also treats as the device lost.)
        Self::open_stream(Box::new(read_port), Box::new(port), path, timeout)
    }

    /// Detect an RNode on a byte stream: `reader` carries what the device
    /// sends, `writer` what it receives. `name` identifies the device in
    /// errors.
    ///
    /// The reader runs on its own thread and must:
    /// - return within [`READ_POLL`] when there is nothing to read, with
    ///   `ErrorKind::TimedOut` or `WouldBlock`, so the thread notices when
    ///   the device is closed;
    /// - return `Ok(0)` (end of stream) or an error only when the device
    ///   is gone. Both are reported by [`Rnode::recv`] as an error, and the
    ///   reader is not read again. An adapter over a library that returns
    ///   0 bytes when a read times out (Android usb-serial does) must turn
    ///   that into `TimedOut`, or an idle device reads as a lost one.
    ///
    /// A write blocks `send`, `configure`, `close` and drop for as long as
    /// it takes; one that fails is treated as described in the module
    /// documentation. [`crate::pipe`] provides both halves in memory; see
    /// there for what the application must do when its link drops.
    pub fn open_stream(
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        name: &str,
        timeout: Duration,
    ) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        let (tx, rx) = mpsc::sync_channel(READER_QUEUE_CAPACITY);
        let stop = Arc::new(AtomicBool::new(false));
        let reader = {
            let stop = stop.clone();
            let mut reader = reader;
            std::thread::Builder::new()
                .name(format!("rnode-rx {name}"))
                .spawn(move || read_loop(reader.as_mut(), &stop, &tx))?
        };
        let mut tx = Transmitter {
            name: name.to_owned(),
            writer,
            stop,
            reader: Some(reader),
            info: DeviceInfo {
                firmware: (0, 0),
                platform: 0,
                mcu: 0,
            },
            detected: false,
            write_failed: false,
            unusable: None,
            closed: false,
        };
        let mut rx = Receiver {
            name: name.to_owned(),
            rx,
            pending: VecDeque::new(),
        };
        tx.write(&[
            Command::Detect,
            Command::QueryFirmware,
            Command::QueryPlatform,
            Command::QueryMcu,
        ])?;
        tx.info = await_detect(&mut Channel(&rx.rx), &mut rx.pending, deadline, |cmds| {
            tx.write(cmds)
        })
        .with_context(|| name.to_owned())?;
        tx.detected = true;
        Ok(Self { tx, rx })
    }

    /// The serial path, or the name given to [`Rnode::open_stream`].
    pub fn path(&self) -> &str {
        &self.tx.name
    }

    pub fn info(&self) -> DeviceInfo {
        self.tx.info
    }

    /// Separate the device's transmitter from its receiver. Dropping the
    /// transmitter closes the device; the receiver then reports the reader
    /// stopped once it has returned what came before.
    pub fn split(self) -> (Transmitter, Receiver) {
        (self.tx, self.rx)
    }

    /// Apply `cfg`, switch the radio on, and check every setting the device
    /// echoes back. Any mismatch, device error or missing echo is an error;
    /// the radio is then switched off again and the device refuses further
    /// use until reopened.
    pub fn configure(&mut self, cfg: &RadioConfig, timeout: Duration) -> Result<Configured> {
        self.tx.usable()?;
        cfg.validate()?;
        let deadline = Instant::now() + timeout;
        let result = self
            .configure_until(cfg, deadline)
            .with_context(|| self.tx.name.clone());
        if let Err(e) = &result {
            self.tx.unusable = Some(format!("configuration failed ({e:#})"));
            // Don't leave a radio on with settings nobody confirmed. If this
            // write fails too, the error above is still the one to report.
            if !self.tx.write_failed {
                let _ = self.tx.write(&[Command::RadioOff]);
            }
        }
        result
    }

    fn configure_until(&mut self, cfg: &RadioConfig, deadline: Instant) -> Result<Configured> {
        let (tx, rx) = (&mut self.tx, &mut self.rx);
        // Whatever arrived before this request isn't an echo of it. This drain
        // shares the deadline and pending-item budget with the echo wait.
        loop {
            ensure!(
                Instant::now() < deadline,
                "device did not confirm every setting in time"
            );
            match rx.rx.try_recv() {
                Ok(Ok(item)) => retain_pending(&mut rx.pending, item)?,
                Ok(Err(e)) => return Err(e).context("reading"),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => bail!("reader stopped"),
            }
        }
        let mut cmds = cfg.commands().to_vec();
        cmds.push(Command::RadioOn);
        tx.write(&cmds)?;
        await_echoes(cfg, &mut Channel(&rx.rx), &mut rx.pending, deadline)
    }

    /// [`Transmitter::send`].
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        self.tx.send(data)
    }

    /// [`Receiver::recv`].
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>> {
        self.rx.recv(timeout)
    }

    /// [`Transmitter::close`].
    pub fn close(self) -> Result<()> {
        self.tx.close()
    }
}

impl Transmitter {
    /// The serial path, or the name given to [`Rnode::open_stream`].
    pub fn path(&self) -> &str {
        &self.name
    }

    fn write(&mut self, cmds: &[Command]) -> Result<()> {
        ensure!(
            !self.write_failed,
            "{}: an earlier write failed; reopen the device",
            self.name
        );
        let mut wire = Vec::new();
        for c in cmds {
            wire.extend(c.encode());
        }
        // No flush: on a serial port it is tcdrain(), which has no timeout,
        // and the bytes are already with the kernel once write_all returns.
        if let Err(e) = self.writer.write_all(&wire) {
            self.write_failed = true;
            self.unusable = Some(format!("write failed: {e}"));
            return Err(e).with_context(|| format!("writing to {}", self.name));
        }
        Ok(())
    }

    fn usable(&self) -> Result<()> {
        match &self.unusable {
            Some(why) => Err(anyhow!("{}: {why}; reopen the device", self.name)),
            None => Ok(()),
        }
    }

    /// Hand one packet (1..=[`MTU`] bytes, one LoRa frame) to the radio.
    /// This returns once the device has the bytes, not when they are on
    /// air: the firmware queues them behind its own channel access, and
    /// reports nothing when the transmission ends.
    pub fn send(&mut self, data: &[u8]) -> Result<()> {
        self.usable()?;
        ensure!(!data.is_empty(), "empty packet");
        ensure!(
            data.len() <= MTU,
            "packet of {} bytes exceeds the {MTU}-byte MTU",
            data.len()
        );
        self.write(&[Command::Data(data.to_vec())])
    }

    /// Switch the radio off, tell the device the host is leaving, and stop
    /// the reader.
    pub fn close(mut self) -> Result<()> {
        self.shutdown()
    }

    fn shutdown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        let r = if self.detected && !self.write_failed {
            self.write(&[Command::RadioOff, Command::Leave])
        } else {
            Ok(())
        };
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        r
    }
}

impl Drop for Transmitter {
    /// Without [`Transmitter::close`], still switch the radio off; errors
    /// can't be reported from here.
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl Receiver {
    /// The next item from the device, waiting up to `timeout`.
    pub fn recv(&mut self, timeout: Duration) -> Result<Option<Incoming>> {
        if let Some(item) = self.pending.pop_front() {
            return Ok(Some(item));
        }
        Channel(&self.rx)
            .next(Instant::now() + timeout)
            .with_context(|| self.name.clone())
    }

    /// The next item from the device, waiting for as long as it takes. An
    /// error once the reader has ended: the device was lost, or its
    /// [`Transmitter`] closed it.
    pub fn wait(&mut self) -> Result<Incoming> {
        if let Some(item) = self.pending.pop_front() {
            return Ok(item);
        }
        match self.rx.recv() {
            Ok(Ok(item)) => Ok(item),
            Ok(Err(e)) => Err(e).with_context(|| format!("reading {}", self.name)),
            Err(mpsc::RecvError) => bail!("{}: reader stopped", self.name),
        }
    }
}

fn read_loop(
    reader: &mut dyn Read,
    stop: &AtomicBool,
    tx: &mpsc::SyncSender<std::io::Result<Incoming>>,
) {
    // Pause input while the caller catches up. A blocking channel send could
    // deadlock shutdown if the transmitter closes while its receiver is idle.
    let forward = |mut item| {
        loop {
            match tx.try_send(item) {
                Ok(()) => return true,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(unsent)) => item = unsent,
            }
            if stop.load(Ordering::Relaxed) {
                return false;
            }
            std::thread::sleep(READ_POLL);
        }
    };
    let mut session = Session::default();
    let mut buf = [0u8; 1024];
    let mut items = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        match reader.read(&mut buf) {
            Ok(0) => {
                forward(Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "the device closed the stream",
                )));
                return;
            }
            Ok(n) => {
                session.push(&buf[..n], &mut items);
                for item in items.drain(..) {
                    if !forward(Ok(item)) {
                        return;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) => {}
            Err(e) => {
                forward(Err(e));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kiss::Frame;
    use crate::protocol::{DeviceError, MalformedFrame, Packet, ParseError};

    /// Replies in order; empty means the deadline passed.
    struct Script(VecDeque<Incoming>);

    impl Source for Script {
        fn next(&mut self, _deadline: Instant) -> Result<Option<Incoming>> {
            Ok(self.0.pop_front())
        }
    }

    fn ev(e: Event) -> Incoming {
        Incoming::Event(e)
    }

    fn packet(b: &[u8]) -> Incoming {
        Incoming::Packet(Packet {
            data: b.to_vec(),
            rssi: Some(-50),
            snr_qdb: Some(40),
        })
    }

    fn other(cmd: u8) -> Incoming {
        ev(Event::Other(Frame {
            cmd,
            payload: vec![1],
        }))
    }

    const CFG: RadioConfig = RadioConfig {
        frequency_hz: 915_000_000,
        bandwidth_hz: 125_000,
        tx_power_dbm: 0,
        spreading_factor: 9,
        coding_rate: 5,
    };

    fn echoes(freq: u32) -> Vec<Incoming> {
        vec![
            ev(Event::Frequency(freq)),
            ev(Event::Bandwidth(125_000)),
            ev(Event::TxPower(0)),
            ev(Event::SpreadingFactor(9)),
            ev(Event::CodingRate(5)),
            ev(Event::RadioState(1)),
        ]
    }

    fn script_deadline() -> Instant {
        // A scripted read returns immediately, including when its input is exhausted.
        Instant::now() + DETECT_RETRY / 2
    }

    fn detect(items: Vec<Incoming>) -> (Result<DeviceInfo>, VecDeque<Incoming>) {
        let mut pending = VecDeque::new();
        let r = await_detect(
            &mut Script(items.into()),
            &mut pending,
            script_deadline(),
            |_| Ok(()),
        );
        (r, pending)
    }

    fn configure(items: Vec<Incoming>) -> (Result<Configured>, VecDeque<Incoming>) {
        let mut pending = VecDeque::new();
        let r = await_echoes(
            &CFG,
            &mut Script(items.into()),
            &mut pending,
            script_deadline(),
        );
        (r, pending)
    }

    #[test]
    fn detection_keeps_everything_else_in_order() {
        let (r, pending) = detect(vec![
            packet(b"early"),
            ev(Event::Detected),
            other(0x25),
            ev(Event::Firmware {
                major: 1,
                minor: 86,
            }),
            ev(Event::Platform(0x70)),
            packet(b"middle"),
            ev(Event::Mcu(0x71)),
        ]);
        assert_eq!(
            r.unwrap(),
            DeviceInfo {
                firmware: (1, 86),
                platform: 0x70,
                mcu: 0x71,
            }
        );
        assert_eq!(
            Vec::from(pending),
            [packet(b"early"), other(0x25), packet(b"middle")]
        );
    }

    /// Delay one ready reply until the requested wakeup, keeping the source
    /// readable at both the retry tick and the absolute deadline.
    struct TimedScript {
        items: Script,
        delay_when_left: usize,
    }

    impl Source for TimedScript {
        fn next(&mut self, deadline: Instant) -> Result<Option<Incoming>> {
            if self.items.0.len() == self.delay_when_left {
                std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            }
            self.items.next(deadline)
        }
    }

    fn detection_replies() -> Vec<Incoming> {
        vec![
            ev(Event::Detected),
            ev(Event::Firmware {
                major: 1,
                minor: 86,
            }),
            ev(Event::Platform(0x70)),
            ev(Event::Mcu(0x71)),
        ]
    }

    #[test]
    fn a_ready_reply_cannot_extend_either_handshake_deadline() {
        let mut detection = TimedScript {
            items: Script(detection_replies().into()),
            delay_when_left: 1,
        };
        let deadline = Instant::now() + Duration::from_millis(10);
        let e =
            await_detect(&mut detection, &mut VecDeque::new(), deadline, |_| Ok(())).unwrap_err();
        assert!(e.to_string().contains("no RNode answered"), "{e}");

        let mut config = TimedScript {
            items: Script(echoes(CFG.frequency_hz).into()),
            delay_when_left: 1,
        };
        let deadline = Instant::now() + Duration::from_millis(10);
        let e = await_echoes(&CFG, &mut config, &mut VecDeque::new(), deadline).unwrap_err();
        assert!(e.to_string().contains("did not confirm"), "{e}");
    }

    #[test]
    fn detection_retries_missing_replies_while_input_is_ready() {
        let mut items = detection_replies();
        items.insert(3, ev(Event::Detected));
        let mut src = TimedScript {
            items: Script(items.into()),
            delay_when_left: 2,
        };
        let mut retries = Vec::new();
        await_detect(
            &mut src,
            &mut VecDeque::new(),
            Instant::now() + Duration::from_secs(5),
            |cmds| {
                retries.push(cmds.to_vec());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(retries, [vec![Command::QueryMcu]]);
    }

    #[test]
    fn both_handshakes_share_one_pending_item_budget() {
        let mut items = vec![other(0x25); MAX_PENDING];
        items.extend(detection_replies());
        let (r, mut pending) = detect(items);
        r.unwrap();
        assert_eq!(pending.len(), MAX_PENDING);

        let mut src = Script(vec![packet(b"extra")].into());
        let e = await_echoes(&CFG, &mut src, &mut pending, script_deadline()).unwrap_err();
        assert!(e.to_string().contains("too many pending items"), "{e}");
        assert_eq!(pending, vec![other(0x25); MAX_PENDING]);

        let (r, pending) = detect(vec![other(0x25); MAX_PENDING + 1]);
        assert!(
            r.unwrap_err()
                .to_string()
                .contains("too many pending items")
        );
        assert_eq!(pending.len(), MAX_PENDING);
    }

    #[test]
    fn detection_failures() {
        let old = vec![
            ev(Event::Detected),
            ev(Event::Firmware {
                major: 1,
                minor: 51,
            }),
            ev(Event::Platform(0x70)),
            ev(Event::Mcu(0x71)),
        ];
        let e = detect(old).0.unwrap_err().to_string();
        assert!(e.contains("older than the required 1.52"), "{e}");

        let e = detect(vec![ev(Event::Detected)]).0.unwrap_err().to_string();
        assert!(e.contains("no RNode answered"), "{e}");

        let e = detect(vec![ev(Event::Error(DeviceError::ModemTimeout))])
            .0
            .unwrap_err();
        assert!(e.to_string().contains("ModemTimeout"), "{e}");

        let bad = Incoming::Malformed(MalformedFrame::Parse(ParseError::NotRnode(0)));
        assert!(detect(vec![bad]).0.is_err());
    }

    #[test]
    fn echoes_within_tolerance_report_the_tuned_frequency() {
        let mut items = vec![packet(b"during")];
        items.extend(echoes(915_000_100));
        items.push(packet(b"after"));
        let mut src = Script(items.into());
        let mut pending = VecDeque::new();
        let c = await_echoes(&CFG, &mut src, &mut pending, script_deadline()).unwrap();
        assert_eq!(c.frequency_hz, 915_000_100);
        assert_eq!(Vec::from(pending), [packet(b"during")]);
        // Nothing after the last echo is consumed.
        assert_eq!(Vec::from(src.0), [packet(b"after")]);
    }

    #[test]
    fn echo_mismatches_fail() {
        let e = configure(echoes(915_000_101)).0.unwrap_err().to_string();
        assert!(e.contains("frequency 915000101 Hz"), "{e}");

        let mut items = echoes(915_000_000);
        items[3] = ev(Event::SpreadingFactor(7));
        items[5] = ev(Event::RadioState(0));
        let e = configure(items).0.unwrap_err().to_string();
        assert!(
            e.contains("SF 7 (asked 9)") && e.contains("radio state 0"),
            "{e}"
        );
    }

    #[test]
    fn missing_echoes_errors_and_malformed_frames_fail() {
        let mut items = echoes(915_000_000);
        items.pop();
        let e = configure(items).0.unwrap_err().to_string();
        assert!(e.contains("did not confirm"), "{e}");

        let mut items = echoes(915_000_000);
        items.insert(2, ev(Event::Error(DeviceError::InitRadio)));
        let e = configure(items).0.unwrap_err().to_string();
        assert!(e.contains("InitRadio"), "{e}");

        let mut items = echoes(915_000_000);
        items.insert(
            1,
            Incoming::Malformed(MalformedFrame::Parse(ParseError::Length {
                cmd: 0x02,
                expected: 4,
                got: 3,
            })),
        );
        assert!(configure(items).0.is_err());
    }

    /// Byte-level: a fake RNode on the far end of two pipes.
    mod stream {
        use std::sync::Mutex;

        use super::*;
        use crate::kiss::{self, Decoder};
        use crate::pipe::{PipeWriter, pipe};
        use crate::protocol::cmd;

        const TIMEOUT: Duration = Duration::from_secs(2);

        /// The device side: what the host wrote to it, frame by frame, and
        /// its way back to the host (`None` once dropped).
        struct Fake {
            heard: Arc<Mutex<Vec<Frame>>>,
            to_host: Arc<Mutex<Option<PipeWriter>>>,
            thread: Option<JoinHandle<()>>,
        }

        type Reply = Box<dyn FnMut(&Frame) -> Vec<u8> + Send>;

        impl Fake {
            /// Start a device that answers each host frame with `reply`'s
            /// bytes; also returns the host's halves of the stream.
            fn start(mut reply: Reply) -> (Self, Box<dyn Read + Send>, Box<dyn Write + Send>) {
                let (host_w, mut dev_r) = pipe();
                let (dev_w, host_r) = pipe();
                let heard = Arc::new(Mutex::new(Vec::new()));
                let to_host = Arc::new(Mutex::new(Some(dev_w)));
                let thread = {
                    let (heard, to_host) = (heard.clone(), to_host.clone());
                    std::thread::spawn(move || {
                        let mut dec = Decoder::default();
                        let mut buf = [0u8; 256];
                        let mut frames = Vec::new();
                        loop {
                            let n = match dev_r.read(&mut buf) {
                                Ok(0) => return,
                                Ok(n) => n,
                                Err(e) if e.kind() == ErrorKind::TimedOut => continue,
                                Err(e) => panic!("{e}"),
                            };
                            dec.push(&buf[..n], &mut frames);
                            for f in frames.drain(..) {
                                let f = f.unwrap();
                                let out = reply(&f);
                                heard.lock().unwrap().push(f);
                                if let Some(w) = to_host.lock().unwrap().as_mut() {
                                    let _ = w.write_all(&out);
                                }
                            }
                        }
                    })
                };
                let fake = Self {
                    heard,
                    to_host,
                    thread: Some(thread),
                };
                (fake, Box::new(host_r), Box::new(host_w))
            }

            fn send(&self, bytes: &[u8]) {
                let mut w = self.to_host.lock().unwrap();
                w.as_mut().unwrap().write_all(bytes).unwrap();
            }

            /// Stop answering and close the stream to the host.
            fn hang_up(&self) {
                self.to_host.lock().unwrap().take();
            }

            /// Every frame the host wrote, once the host has dropped its
            /// writer.
            fn heard_all(mut self) -> Vec<Frame> {
                self.thread.take().unwrap().join().unwrap();
                self.heard.lock().unwrap().clone()
            }
        }

        fn frame(c: &Command) -> Frame {
            let mut out = Vec::new();
            Decoder::default().push(&c.encode(), &mut out);
            out.pop().unwrap().unwrap()
        }

        fn frames(cs: &[Command]) -> Vec<Frame> {
            cs.iter().map(frame).collect()
        }

        /// What an RNode on firmware 1.86 answers: detection, versions,
        /// and an echo of each setting.
        fn rnode(f: &Frame) -> Vec<u8> {
            match f.cmd {
                cmd::DETECT => kiss::encode(cmd::DETECT, &[cmd::DETECT_RESP]),
                cmd::FW_VERSION => kiss::encode(cmd::FW_VERSION, &[1, 86]),
                cmd::PLATFORM => kiss::encode(cmd::PLATFORM, &[0x70]),
                cmd::MCU => kiss::encode(cmd::MCU, &[0x71]),
                cmd::FREQUENCY
                | cmd::BANDWIDTH
                | cmd::TX_POWER
                | cmd::SF
                | cmd::CR
                | cmd::RADIO_STATE => kiss::encode(f.cmd, &f.payload),
                _ => Vec::new(),
            }
        }

        fn open(reply: Reply, timeout: Duration) -> (Fake, Result<Rnode>) {
            let (fake, r, w) = Fake::start(reply);
            let dev = Rnode::open_stream(r, w, "fake", timeout);
            (fake, dev)
        }

        const DETECT: [Command; 4] = [
            Command::Detect,
            Command::QueryFirmware,
            Command::QueryPlatform,
            Command::QueryMcu,
        ];

        #[test]
        fn configure_send_receive_and_close_on_the_wire() {
            let (fake, dev) = open(Box::new(rnode), TIMEOUT);
            let mut dev = dev.unwrap();
            assert_eq!(dev.path(), "fake");
            assert_eq!(
                dev.info(),
                DeviceInfo {
                    firmware: (1, 86),
                    platform: 0x70,
                    mcu: 0x71,
                }
            );
            let c = dev.configure(&CFG, TIMEOUT).unwrap();
            assert_eq!(c.frequency_hz, CFG.frequency_hz);
            dev.send(b"hello").unwrap();

            // A packet with its signal report, payload bytes needing escapes.
            let mut wire = kiss::encode(cmd::STAT_RSSI, &[107]); // -50 dBm
            wire.extend(kiss::encode(cmd::STAT_SNR, &[40]));
            wire.extend(kiss::encode(cmd::DATA, &[0xC0, 0xDB, 7]));
            fake.send(&wire);
            assert_eq!(
                dev.recv(TIMEOUT).unwrap(),
                Some(Incoming::Packet(Packet {
                    data: vec![0xC0, 0xDB, 7],
                    rssi: Some(-50),
                    snr_qdb: Some(40),
                }))
            );
            assert_eq!(dev.recv(Duration::from_millis(100)).unwrap(), None);

            drop(dev);
            let mut expect = DETECT.to_vec();
            expect.extend(CFG.commands());
            expect.extend([
                Command::RadioOn,
                Command::Data(b"hello".to_vec()),
                Command::RadioOff,
                Command::Leave,
            ]);
            assert_eq!(fake.heard_all(), frames(&expect));
        }

        /// Over BLE NUS the 4th initial detection reply (`Mcu`) can be dropped
        /// by the peripheral's notification queue; `open_stream` re-queries
        /// only the missing command and completes without timing out.
        #[test]
        fn dropped_mcu_reply_is_requeried_before_timeout() {
            let mut mcu_seen = 0u8;
            let reply: Reply = Box::new(move |f: &Frame| {
                if f.cmd == cmd::MCU {
                    mcu_seen += 1;
                    if mcu_seen == 1 {
                        return Vec::new();
                    }
                }
                rnode(f)
            });
            let (fake, dev) = open(reply, Duration::from_secs(3));
            let dev = dev.unwrap();
            assert_eq!(dev.info().mcu, 0x71);
            drop(dev);
            let mut expect = DETECT.to_vec();
            expect.extend([Command::QueryMcu, Command::RadioOff, Command::Leave]);
            assert_eq!(fake.heard_all(), frames(&expect));
        }

        /// Split: a receiver blocked in `wait` holds up no send, gets what
        /// the device sends, and ends with an error once the transmitter is
        /// dropped, which still shuts the device down.
        #[test]
        fn a_split_device_sends_while_its_receiver_waits() {
            let (fake, dev) = open(Box::new(rnode), TIMEOUT);
            let mut dev = dev.unwrap();
            dev.configure(&CFG, TIMEOUT).unwrap();
            let (mut tx, mut rx) = dev.split();
            let waiter = std::thread::spawn(move || {
                let first = rx.wait().unwrap();
                // Then the echo of the radio switched off at shutdown, say,
                // until the reader stops.
                loop {
                    if let Err(e) = rx.wait() {
                        return (first, e);
                    }
                }
            });
            std::thread::sleep(Duration::from_millis(100));
            tx.send(b"out").unwrap();
            fake.send(&kiss::encode(cmd::DATA, b"in"));
            // Wait until the device has heard the send before closing.
            let start = Instant::now();
            while !fake
                .heard
                .lock()
                .unwrap()
                .contains(&frame(&Command::Data(b"out".to_vec())))
            {
                assert!(start.elapsed() < TIMEOUT, "the send never arrived");
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(100));
            drop(tx);
            let (first, e) = waiter.join().unwrap();
            assert_eq!(
                first,
                Incoming::Packet(Packet {
                    data: b"in".to_vec(),
                    rssi: None,
                    snr_qdb: None,
                })
            );
            assert!(format!("{e:#}").contains("reader stopped"), "{e:#}");
            let heard = fake.heard_all();
            assert_eq!(
                heard[heard.len() - 2..],
                frames(&[Command::RadioOff, Command::Leave])
            );
        }

        #[test]
        fn device_hang_up_is_an_error_from_recv() {
            let (fake, dev) = open(Box::new(rnode), TIMEOUT);
            let mut dev = dev.unwrap();
            fake.hang_up();
            let start = Instant::now();
            let e = dev.recv(TIMEOUT).unwrap_err();
            assert!(format!("{e:#}").contains("closed the stream"), "{e:#}");
            // The reader has ended; later calls fail too, without waiting.
            assert!(dev.recv(TIMEOUT).is_err());
            assert!(start.elapsed() < TIMEOUT, "took {:?}", start.elapsed());
            // Shutdown still tells a device that may be listening.
            drop(dev);
            let heard = fake.heard_all();
            assert_eq!(
                heard[heard.len() - 2..],
                frames(&[Command::RadioOff, Command::Leave])
            );
        }

        #[test]
        fn closing_with_the_device_gone_fails_without_hanging() {
            // The device answers detection, then drops both its halves.
            let (host_w, mut dev_r) = pipe();
            let (mut dev_w, host_r) = pipe();
            let device = std::thread::spawn(move || {
                let mut buf = [0u8; 256];
                let mut dec = Decoder::default();
                let mut frames = Vec::new();
                let mut seen = 0;
                while seen < DETECT.len() {
                    if let Ok(n) = dev_r.read(&mut buf) {
                        dec.push(&buf[..n], &mut frames);
                    }
                    for f in frames.drain(..) {
                        seen += 1;
                        dev_w.write_all(&rnode(&f.unwrap())).unwrap();
                    }
                }
            });
            let dev = Rnode::open_stream(Box::new(host_r), Box::new(host_w), "fake", TIMEOUT);
            let dev = dev.unwrap();
            device.join().unwrap();
            let start = Instant::now();
            let e = dev.close().unwrap_err();
            assert!(start.elapsed() < TIMEOUT, "took {:?}", start.elapsed());
            assert!(format!("{e:#}").contains("reader is gone"), "{e:#}");
        }

        #[test]
        fn no_answer_or_a_hang_up_fails_open_in_time() {
            let start = Instant::now();
            let (fake, dev) = open(Box::new(|_| Vec::new()), Duration::from_millis(200));
            let e = dev.err().unwrap();
            assert!(format!("{e:#}").contains("no RNode answered"), "{e:#}");
            assert!(start.elapsed() < TIMEOUT);
            // Nothing is written at shutdown to a device that never answered.
            assert_eq!(fake.heard_all(), frames(&DETECT));

            let start = Instant::now();
            let (fake, r, w) = Fake::start(Box::new(|_| Vec::new()));
            fake.hang_up();
            let e = Rnode::open_stream(r, w, "fake", TIMEOUT).err().unwrap();
            assert!(format!("{e:#}").contains("closed the stream"), "{e:#}");
            assert!(start.elapsed() < TIMEOUT, "took {:?}", start.elapsed());
        }

        #[test]
        fn a_foreign_device_fails_open() {
            let (_fake, dev) = open(
                Box::new(|f: &Frame| match f.cmd {
                    cmd::DETECT => kiss::encode(cmd::DETECT, &[0x00]),
                    _ => rnode(f),
                }),
                TIMEOUT,
            );
            let e = dev.err().unwrap();
            assert!(format!("{e:#}").contains("not an RNode"), "{e:#}");
        }

        #[test]
        fn a_wrong_echo_fails_configure_and_switches_the_radio_off() {
            let (fake, dev) = open(
                Box::new(|f: &Frame| match f.cmd {
                    cmd::SF => kiss::encode(cmd::SF, &[7]),
                    _ => rnode(f),
                }),
                TIMEOUT,
            );
            let mut dev = dev.unwrap();
            let e = dev.configure(&CFG, TIMEOUT).unwrap_err();
            assert!(format!("{e:#}").contains("SF 7 (asked 9)"), "{e:#}");
            let e = dev.send(b"x").unwrap_err();
            assert!(format!("{e:#}").contains("reopen the device"), "{e:#}");
            drop(dev);
            let heard = fake.heard_all();
            // RadioOn, RadioOff after the failure, then shutdown's pair.
            assert_eq!(
                heard[heard.len() - 4..],
                frames(&[
                    Command::RadioOn,
                    Command::RadioOff,
                    Command::RadioOff,
                    Command::Leave,
                ])
            );
        }

        #[test]
        fn expired_configuration_stops_before_sending_settings() {
            let (fake, dev) = open(Box::new(rnode), TIMEOUT);
            let mut dev = dev.unwrap();
            let e = dev.configure(&CFG, Duration::ZERO).unwrap_err();
            assert!(format!("{e:#}").contains("did not confirm"), "{e:#}");
            assert!(dev.send(b"x").unwrap_err().to_string().contains("reopen"));
            dev.close().unwrap();
            let mut expected = DETECT.to_vec();
            expected.extend([Command::RadioOff, Command::RadioOff, Command::Leave]);
            assert_eq!(fake.heard_all(), frames(&expected));
        }

        #[test]
        fn missing_echoes_fail_configure_in_time() {
            let (_fake, dev) = open(
                Box::new(|f: &Frame| match f.cmd {
                    cmd::RADIO_STATE => Vec::new(),
                    _ => rnode(f),
                }),
                TIMEOUT,
            );
            let mut dev = dev.unwrap();
            let start = Instant::now();
            let e = dev.configure(&CFG, Duration::from_millis(200)).unwrap_err();
            assert!(format!("{e:#}").contains("did not confirm"), "{e:#}");
            assert!(start.elapsed() < TIMEOUT);
        }

        #[test]
        fn per_frame_device_errors_are_not_device_loss() {
            let (fake, dev) = open(Box::new(rnode), TIMEOUT);
            let mut dev = dev.unwrap();
            dev.configure(&CFG, TIMEOUT).unwrap();
            let mut wire = kiss::encode(cmd::ERROR, &[0x02]);
            wire.extend(kiss::encode(cmd::ERROR, &[0x04]));
            fake.send(&wire);
            for want in [DeviceError::TxFailed, DeviceError::QueueFull] {
                assert_eq!(dev.recv(TIMEOUT).unwrap(), Some(ev(Event::Error(want))));
            }
            dev.send(b"after").unwrap();
            fake.send(&kiss::encode(cmd::DATA, b"in"));
            assert_eq!(
                dev.recv(TIMEOUT).unwrap(),
                Some(Incoming::Packet(Packet {
                    data: b"in".to_vec(),
                    rssi: None,
                    snr_qdb: None,
                }))
            );
            drop(dev);
            assert!(
                fake.heard_all()
                    .contains(&frame(&Command::Data(b"after".to_vec())))
            );
        }

        /// A reader that returns `script` in order, then times out; it
        /// sets `dropped` when the rx thread lets go of it.
        struct Scripted {
            script: VecDeque<std::io::Result<Vec<u8>>>,
            dropped: Arc<AtomicBool>,
        }

        impl Read for Scripted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.script.pop_front() {
                    Some(Ok(bytes)) => {
                        buf[..bytes.len()].copy_from_slice(&bytes);
                        Ok(bytes.len())
                    }
                    Some(Err(e)) => Err(e),
                    None => {
                        std::thread::sleep(Duration::from_millis(10));
                        Err(ErrorKind::TimedOut.into())
                    }
                }
            }
        }

        impl Drop for Scripted {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Relaxed);
            }
        }

        /// The device's answers to detection, as one read.
        fn detect_replies() -> Vec<u8> {
            DETECT.iter().flat_map(|c| rnode(&frame(c))).collect()
        }

        fn open_scripted(
            script: Vec<std::io::Result<Vec<u8>>>,
        ) -> (Arc<AtomicBool>, Result<Rnode>) {
            let dropped = Arc::new(AtomicBool::new(false));
            let reader = Scripted {
                script: script.into(),
                dropped: dropped.clone(),
            };
            let dev = Rnode::open_stream(
                Box::new(reader),
                Box::new(std::io::sink()),
                "scripted",
                TIMEOUT,
            );
            (dropped, dev)
        }

        /// The last read starts only after every packet is in the queue.
        fn full_split_receiver() -> (Transmitter, Receiver) {
            struct BrokenLink(mpsc::Sender<()>);
            impl Read for BrokenLink {
                fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                    self.0.send(()).unwrap();
                    Err(ErrorKind::BrokenPipe.into())
                }
            }
            let (signal, full) = mpsc::channel();
            let mut wire = detect_replies();
            for i in 0..READER_QUEUE_CAPACITY {
                wire.extend(kiss::encode(cmd::DATA, &(i as u16).to_be_bytes()));
            }
            let input = std::io::Cursor::new(wire).chain(BrokenLink(signal));
            let dev =
                Rnode::open_stream(Box::new(input), Box::new(std::io::sink()), "full", TIMEOUT)
                    .unwrap();
            full.recv_timeout(TIMEOUT).unwrap();
            dev.split()
        }

        fn drain_full_queue(rx: &mut Receiver) {
            for i in 0..READER_QUEUE_CAPACITY {
                let Incoming::Packet(packet) = rx.recv(Duration::ZERO).unwrap().unwrap() else {
                    panic!("expected a packet");
                };
                assert_eq!(packet.data, (i as u16).to_be_bytes());
            }
        }

        #[test]
        fn a_full_reader_preserves_queued_packets_and_the_read_error() {
            let (_tx, mut rx) = full_split_receiver();
            drain_full_queue(&mut rx);
            let e = rx.recv(TIMEOUT).unwrap_err();
            assert_eq!(
                e.downcast_ref::<std::io::Error>().unwrap().kind(),
                ErrorKind::BrokenPipe
            );
        }

        #[test]
        fn closing_with_a_full_split_receiver_joins_the_reader() {
            let (tx, mut rx) = full_split_receiver();
            let (done, closed) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(tx.close());
            });
            closed
                .recv_timeout(TIMEOUT)
                .expect("reader stopped with a full queue")
                .unwrap();
            drain_full_queue(&mut rx);
            assert!(
                rx.wait()
                    .unwrap_err()
                    .to_string()
                    .contains("reader stopped")
            );
        }

        #[test]
        fn a_read_error_is_an_error_from_recv_and_ends_the_reader() {
            // What serialport returns when the tty is hung up.
            let (dropped, dev) = open_scripted(vec![
                Ok(detect_replies()),
                Err(ErrorKind::BrokenPipe.into()),
            ]);
            let mut dev = dev.unwrap();
            let e = dev.recv(TIMEOUT).unwrap_err();
            let io = e.downcast_ref::<std::io::Error>().unwrap();
            assert_eq!(io.kind(), ErrorKind::BrokenPipe, "{e:#}");
            let start = Instant::now();
            while !dropped.load(Ordering::Relaxed) {
                assert!(start.elapsed() < TIMEOUT, "the rx thread kept running");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        #[test]
        fn would_block_while_idle_is_not_an_error() {
            let would_block = || Err(ErrorKind::WouldBlock.into());
            let (_dropped, dev) = open_scripted(vec![
                would_block(),
                would_block(),
                Ok(detect_replies()),
                would_block(),
                Ok(kiss::encode(cmd::DATA, b"late")),
            ]);
            let mut dev = dev.unwrap();
            assert_eq!(
                dev.recv(TIMEOUT).unwrap(),
                Some(Incoming::Packet(Packet {
                    data: b"late".to_vec(),
                    rssi: None,
                    snr_qdb: None,
                }))
            );
        }
    }
}
