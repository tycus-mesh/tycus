//! `rnode::protocol::Session` on an arbitrary byte stream, delivered in
//! arbitrary chunks.
//!
//! - Never panics.
//! - How the stream is cut into reads doesn't change the outcome: the exact
//!   same `Incoming` items come out whether fed whole, in chunks of `cut + 1`,
//!   or one byte at a time.
//! - Every `Incoming::Packet` respects `MAX_RECEIVED` and has finite `snr_db()`.
//! - `Session` always consumes `Rssi`/`Snr` reports and converts `Data` into
//!   `Incoming::Packet`, never emitting raw `Event::Rssi`, `Event::Snr`, or
//!   `Event::Data`.
//! - `Event::Other` never carries a known RNode command byte.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rnode::protocol::{Event, Incoming, MAX_RECEIVED, Session, cmd};

fn is_known_cmd(c: u8) -> bool {
    matches!(
        c,
        cmd::DATA
            | cmd::FREQUENCY
            | cmd::BANDWIDTH
            | cmd::TX_POWER
            | cmd::SF
            | cmd::CR
            | cmd::RADIO_STATE
            | cmd::DETECT
            | cmd::READY
            | cmd::STAT_RX
            | cmd::STAT_TX
            | cmd::STAT_RSSI
            | cmd::STAT_SNR
            | cmd::PLATFORM
            | cmd::MCU
            | cmd::FW_VERSION
            | cmd::ERROR
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&cut, stream)) = data.split_first() else {
        return;
    };
    let step = usize::from(cut) + 1;

    let mut whole_s = Session::default();
    let mut whole = Vec::new();
    whole_s.push(stream, &mut whole);

    let mut chunked_s = Session::default();
    let mut chunked = Vec::new();
    for part in stream.chunks(step) {
        chunked_s.push(part, &mut chunked);
    }
    assert_eq!(
        chunked, whole,
        "chunked session differed from whole session"
    );

    let mut byte_s = Session::default();
    let mut by_byte = Vec::new();
    for b in stream {
        byte_s.push(std::slice::from_ref(b), &mut by_byte);
    }
    assert_eq!(
        by_byte, whole,
        "byte-at-a-time session differed from whole session"
    );

    for item in whole {
        match item {
            Incoming::Packet(p) => {
                assert!(
                    p.data.len() <= MAX_RECEIVED,
                    "packet length {} exceeds MAX_RECEIVED {}",
                    p.data.len(),
                    MAX_RECEIVED
                );
                if let Some(snr) = p.snr_db() {
                    assert!(snr.is_finite());
                }
            }
            Incoming::Event(ev) => match ev {
                Event::Rssi(_) | Event::Snr(_) | Event::Data(_) => {
                    panic!("Session leaked raw event {ev:?}");
                }
                Event::Other(f) => {
                    assert!(
                        !is_known_cmd(f.cmd),
                        "known command {:#04x} fell through to Event::Other",
                        f.cmd
                    );
                }
                _ => {}
            },
            Incoming::Malformed(_) => {}
        }
    }
});
