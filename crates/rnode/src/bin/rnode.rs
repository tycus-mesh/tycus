//! Hardware checks for RNode radios.
//!
//! ```text
//! rnode info <port>
//! rnode ping <port-a> <port-b> --freq <hz> --bw <hz> --txp <dbm> --sf <n> --cr <n>
//!            [--count <n>] [--sizes <bytes,...>] [--verbose]
//! ```
//!
//! Frequency, bandwidth and power have no defaults: they are a legal choice
//! for where the radios are. `ping` sends random payloads each way and
//! reports delivery, latency (send to receipt, so airtime plus serial and
//! firmware handling), RSSI, SNR, and any packet received that isn't the
//! one sent, classified against recent payloads. `--verbose` adds what the
//! sending device reported after each send.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use rnode::protocol::Event;
use rnode::{Incoming, RadioConfig, Rnode};

const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
const CONFIG_TIMEOUT: Duration = Duration::from_secs(3);
/// Longer than the airtime of a full frame at SF12/125 kHz (about 9.3 s for
/// 254 bytes), plus margin.
const PACKET_TIMEOUT: Duration = Duration::from_secs(20);
const POLL: Duration = Duration::from_millis(2);

fn opt<'a>(args: &'a [&'a str], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1])
}

fn need<T: std::str::FromStr>(args: &[&str], flag: &str) -> Result<T>
where
    T::Err: std::error::Error + Send + Sync + 'static,
{
    opt(args, flag)
        .with_context(|| format!("{flag} is required"))?
        .parse()
        .with_context(|| flag.to_string())
}

fn radio_config(args: &[&str]) -> Result<RadioConfig> {
    Ok(RadioConfig {
        frequency_hz: need(args, "--freq")?,
        bandwidth_hz: need(args, "--bw")?,
        tx_power_dbm: need(args, "--txp")?,
        spreading_factor: need(args, "--sf")?,
        coding_rate: need(args, "--cr")?,
    })
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["info", port] => {
            let dev = Rnode::open(port, OPEN_TIMEOUT)?;
            let i = dev.info();
            println!(
                "{port}: RNode firmware {}.{}, platform {:#04x}, mcu {:#04x}",
                i.firmware.0, i.firmware.1, i.platform, i.mcu
            );
            dev.close()
        }
        ["ping", pa, pb, rest @ ..] => ping(pa, pb, rest),
        _ => bail!("usage: see the `rnode` source header (info | ping)"),
    }
}

fn ping(pa: &str, pb: &str, rest: &[&str]) -> Result<()> {
    let cfg = radio_config(rest)?;
    let count: usize = opt(rest, "--count")
        .map(str::parse)
        .transpose()?
        .unwrap_or(3);
    let sizes: Vec<usize> = opt(rest, "--sizes")
        .unwrap_or("16,64,115,200,254")
        .split(',')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .context("--sizes")?;
    let verbose = rest.contains(&"--verbose");
    let mut a = Rnode::open(pa, OPEN_TIMEOUT)?;
    let mut b = Rnode::open(pb, OPEN_TIMEOUT)?;
    for (name, d) in [("A", &mut a), ("B", &mut b)] {
        let c = d.configure(&cfg, CONFIG_TIMEOUT)?;
        let i = d.info();
        println!(
            "{name} {}: firmware {}.{}, tuned {} Hz, {:?}",
            d.path(),
            i.firmware.0,
            i.firmware.1,
            c.frequency_hz,
            cfg
        );
    }
    // Let both radios settle into receive.
    std::thread::sleep(Duration::from_millis(500));
    for d in [&mut a, &mut b] {
        for p in settle(d)? {
            println!("before the run, on {}: {p}", d.path());
        }
    }
    let (mut lost, mut foreign_total, mut slowest) = (0, 0, 0u128);
    // Recently sent payloads, newest first, to identify unexpected packets.
    let mut recent: VecDeque<Vec<u8>> = VecDeque::new();
    for &size in &sizes {
        for (label, ab) in [("A>B", true), ("B>A", false)] {
            let (tx, rx) = if ab {
                (&mut a, &mut b)
            } else {
                (&mut b, &mut a)
            };
            let mut lat = Vec::new();
            let mut last = (None, None);
            let mut sender_saw = Vec::new();
            let mut foreign = Vec::new();
            for _ in 0..count {
                let payload = random_payload(size);
                recent.push_front(payload.clone());
                recent.truncate(8);
                let got = one(tx, rx, &payload, &recent, &mut sender_saw, &mut foreign)?;
                match got {
                    Some(r) => {
                        slowest = slowest.max(r.ms);
                        lat.push(r.ms);
                        last = (r.rssi, r.snr_db);
                    }
                    None => lost += 1,
                }
            }
            foreign_total += foreign.len();
            println!(
                "{size:4} B {label}: {}/{count} latency_ms={lat:?} rssi={:?} snr_db={:?} \
                 foreign={foreign:?}{}",
                lat.len(),
                last.0,
                last.1,
                if verbose {
                    format!(" sender_saw={sender_saw:?}")
                } else {
                    String::new()
                }
            );
        }
    }
    // A stray arrives at most one frame after the packet it follows: wait
    // out the longest delivery seen, then a margin.
    let window = Duration::from_millis(slowest as u64 + 500);
    let after = leftovers(&mut a, &mut b, window, &recent)?;
    if !after.is_empty() {
        println!("after the run: {after:?}");
    }
    foreign_total += after.len();
    a.close()?;
    b.close()?;
    if lost > 0 || foreign_total > 0 {
        bail!("{lost} packets lost, {foreign_total} unexpected packets received");
    }
    Ok(())
}

/// What an unexpected packet is, relative to recently sent payloads
/// (`recent[0]` is the one in flight): `head1` is the first part of the
/// payload sent before it, `tail0` the end of the current one.
fn classify(p: &[u8], recent: &VecDeque<Vec<u8>>) -> String {
    for (age, r) in recent.iter().enumerate() {
        if p == r.as_slice() {
            return format!("whole{age}");
        }
        if r.starts_with(p) {
            return format!("head{age}");
        }
        if r.ends_with(p) {
            return format!("tail{age}");
        }
    }
    "unrelated".to_owned()
}

/// A payload that arrived intact.
#[derive(Clone, Copy)]
struct Received {
    /// From the send call returning to receipt.
    ms: u128,
    rssi: Option<i16>,
    snr_db: Option<f32>,
}

/// Send `payload` on `tx`, wait for it on `rx`. Returns `None` if it never
/// arrived. Both radios are read throughout: any packet that isn't this
/// payload's first delivery (on either radio) is classified into
/// `foreign`, and a device error or malformed frame from either ends the
/// run. Other reports from `tx` go into `sender_saw`.
fn one(
    tx: &mut Rnode,
    rx: &mut Rnode,
    payload: &[u8],
    recent: &VecDeque<Vec<u8>>,
    sender_saw: &mut Vec<String>,
    foreign: &mut Vec<String>,
) -> Result<Option<Received>> {
    let t0 = Instant::now();
    tx.send(payload)?;
    let deadline = t0 + PACKET_TIMEOUT;
    let mut got: Option<Received> = None;
    while Instant::now() < deadline {
        while let Some(item) = tx.recv(Duration::ZERO)? {
            match item {
                Incoming::Packet(p) => foreign.push(format!(
                    "{}B {} on sender@{}ms",
                    p.data.len(),
                    classify(&p.data, recent),
                    t0.elapsed().as_millis()
                )),
                other => {
                    fatal(tx, &other)?;
                    sender_saw.push(describe(&other, t0));
                }
            }
        }
        // After delivery, keep listening briefly for a stray copy.
        if got.is_some_and(|r| t0.elapsed() > Duration::from_millis(r.ms as u64 + 300)) {
            break;
        }
        match rx.recv(POLL)? {
            Some(Incoming::Packet(p)) if got.is_none() && p.data == payload => {
                got = Some(Received {
                    ms: t0.elapsed().as_millis(),
                    rssi: p.rssi,
                    snr_db: p.snr_db(),
                });
            }
            Some(Incoming::Packet(p)) => foreign.push(format!(
                "{}B {}@{}ms",
                p.data.len(),
                classify(&p.data, recent),
                t0.elapsed().as_millis()
            )),
            Some(other) => fatal(rx, &other)?,
            None => {}
        }
    }
    Ok(got)
}

/// A device error or malformed frame ends the run.
fn fatal(d: &Rnode, item: &Incoming) -> Result<()> {
    match item {
        Incoming::Event(Event::Error(e)) => bail!("{}: device error {e:?}", d.path()),
        Incoming::Malformed(e) => bail!("{}: {e}", d.path()),
        _ => Ok(()),
    }
}

/// Packets arriving on either radio within `window` after the last
/// exchange: all of them are unexpected. Both radios are read throughout,
/// and once more at the end however short the window.
fn leftovers(
    a: &mut Rnode,
    b: &mut Rnode,
    window: Duration,
    recent: &VecDeque<Vec<u8>>,
) -> Result<Vec<String>> {
    let end = Instant::now() + window;
    let mut out = Vec::new();
    loop {
        let last = Instant::now() >= end;
        for d in [&mut *a, &mut *b] {
            let wait = if last { Duration::ZERO } else { POLL };
            while let Some(item) = d.recv(wait)? {
                match item {
                    Incoming::Packet(p) => out.push(format!(
                        "{}B {} after the run on {}",
                        p.data.len(),
                        classify(&p.data, recent),
                        d.path()
                    )),
                    other => fatal(d, &other)?,
                }
                if !last {
                    break;
                }
            }
        }
        if last {
            return Ok(out);
        }
    }
}

fn describe(item: &Incoming, t0: Instant) -> String {
    let ms = t0.elapsed().as_millis();
    match item {
        Incoming::Event(Event::Other(f)) => format!("cmd{:#04x}@{ms}ms", f.cmd),
        Incoming::Event(e) => format!("{e:?}@{ms}ms"),
        Incoming::Packet(p) => format!("packet({}B)@{ms}ms", p.data.len()),
        Incoming::Malformed(e) => format!("malformed({e})@{ms}ms"),
    }
}

/// Read what `d` reports after configuration until it goes quiet. A device
/// error or malformed frame ends the run; packets (someone else on the
/// channel) are returned for display.
fn settle(d: &mut Rnode) -> Result<Vec<String>> {
    let mut packets = Vec::new();
    while let Some(item) = d.recv(Duration::from_millis(50))? {
        match item {
            Incoming::Packet(p) => packets.push(format!("{}B", p.data.len())),
            other => fatal(d, &other)?,
        }
    }
    Ok(packets)
}

/// Payload bytes from the OS RNG, so each packet is distinguishable.
fn random_payload(n: usize) -> Vec<u8> {
    use std::io::Read as _;
    let mut v = vec![0; n];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut v))
        .expect("/dev/urandom");
    v
}
