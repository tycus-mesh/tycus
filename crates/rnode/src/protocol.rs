//! The RNode host protocol (RNode_Firmware, as RNS 1.6 drives it): typed
//! commands, typed device events, and the radio settings with the ranges
//! the firmware accepts.
//!
//! Sans-IO: [`Session`] turns received bytes into [`Incoming`] items and
//! attaches each packet's RSSI and SNR, which the firmware sends as
//! separate frames just before the packet.

use thiserror::Error;

use crate::kiss::{self, DecodeError, Decoder, Frame};

/// Largest packet this driver sends: one LoRa frame (255 bytes on air,
/// including the firmware's 1-byte header).
///
/// The firmware can carry up to [`MAX_RECEIVED`] bytes by splitting a
/// packet over two frames, but its reassembly is not safe to rely on: on
/// firmware 1.86 a 508-byte packet is followed by a stray header-only
/// frame, and when the next split packet draws the same 4-bit sequence
/// number (1 in 16) the receiver delivers its two halves as two separate,
/// apparently whole packets. LoRa's CRC can't catch this. Seen twice in 38
/// such packets on two RAK4631s (`results/r4a_rnode.md`). Fragmentation
/// belongs to the link layer above.
pub const MTU: usize = 254;

/// Largest packet the firmware can deliver to the host (a split packet,
/// from a sender that uses the firmware's splitting).
pub const MAX_RECEIVED: usize = 508;

/// Oldest firmware this driver accepts (RNS 1.6's requirement).
pub const MIN_FIRMWARE: (u8, u8) = (1, 52);

/// The firmware reports RSSI as `dBm + RSSI_OFFSET` in one byte.
pub const RSSI_OFFSET: i16 = 157;

/// Command bytes.
pub mod cmd {
    pub const DATA: u8 = 0x00;
    pub const FREQUENCY: u8 = 0x01;
    pub const BANDWIDTH: u8 = 0x02;
    pub const TX_POWER: u8 = 0x03;
    pub const SF: u8 = 0x04;
    pub const CR: u8 = 0x05;
    pub const RADIO_STATE: u8 = 0x06;
    pub const DETECT: u8 = 0x08;
    pub const LEAVE: u8 = 0x0A;
    pub const READY: u8 = 0x0F;
    pub const STAT_RX: u8 = 0x21;
    pub const STAT_TX: u8 = 0x22;
    pub const STAT_RSSI: u8 = 0x23;
    pub const STAT_SNR: u8 = 0x24;
    pub const PLATFORM: u8 = 0x48;
    pub const MCU: u8 = 0x49;
    pub const FW_VERSION: u8 = 0x50;
    pub const ERROR: u8 = 0x90;

    pub const DETECT_REQ: u8 = 0x73;
    pub const DETECT_RESP: u8 = 0x46;
    pub const LEAVE_ARG: u8 = 0xFF;
}

/// Radio settings. There are no defaults: frequency, bandwidth and power
/// are a legal choice for the place the radio is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadioConfig {
    pub frequency_hz: u32,
    pub bandwidth_hz: u32,
    pub tx_power_dbm: u8,
    /// 5..=12.
    pub spreading_factor: u8,
    /// RNode coding rate 5..=8, meaning 4/5..4/8.
    pub coding_rate: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ConfigError {
    #[error("bandwidth {0} Hz outside 7800..=1625000")]
    Bandwidth(u32),
    #[error("TX power {0} dBm outside 0..=37")]
    TxPower(u8),
    #[error("spreading factor {0} outside 5..=12")]
    SpreadingFactor(u8),
    #[error("coding rate {0} outside 5..=8")]
    CodingRate(u8),
    #[error("frequency {0} Hz outside 137 MHz..=3 GHz")]
    Frequency(u32),
}

impl RadioConfig {
    /// The ranges RNS checks before configuring an RNode. Firmware 1.86
    /// doesn't range-check the frequency itself (it stores and echoes any
    /// value), so this check is the guard against an out-of-band one. The
    /// device's echoes are checked after configuring.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(137_000_000..=3_000_000_000).contains(&self.frequency_hz) {
            return Err(ConfigError::Frequency(self.frequency_hz));
        }
        if !(7_800..=1_625_000).contains(&self.bandwidth_hz) {
            return Err(ConfigError::Bandwidth(self.bandwidth_hz));
        }
        if self.tx_power_dbm > 37 {
            return Err(ConfigError::TxPower(self.tx_power_dbm));
        }
        if !(5..=12).contains(&self.spreading_factor) {
            return Err(ConfigError::SpreadingFactor(self.spreading_factor));
        }
        if !(5..=8).contains(&self.coding_rate) {
            return Err(ConfigError::CodingRate(self.coding_rate));
        }
        Ok(())
    }

    /// The commands that apply these settings, in RNS's order.
    pub fn commands(&self) -> [Command; 5] {
        [
            Command::Frequency(self.frequency_hz),
            Command::Bandwidth(self.bandwidth_hz),
            Command::TxPower(self.tx_power_dbm),
            Command::SpreadingFactor(self.spreading_factor),
            Command::CodingRate(self.coding_rate),
        ]
    }
}

/// Host-to-device commands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Detect,
    QueryFirmware,
    QueryPlatform,
    QueryMcu,
    Frequency(u32),
    Bandwidth(u32),
    TxPower(u8),
    SpreadingFactor(u8),
    CodingRate(u8),
    RadioOn,
    RadioOff,
    /// Tell the device the host is going away.
    Leave,
    /// Transmit a packet.
    Data(Vec<u8>),
}

impl Command {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Detect => kiss::encode(cmd::DETECT, &[cmd::DETECT_REQ]),
            Self::QueryFirmware => kiss::encode(cmd::FW_VERSION, &[0]),
            Self::QueryPlatform => kiss::encode(cmd::PLATFORM, &[0]),
            Self::QueryMcu => kiss::encode(cmd::MCU, &[0]),
            Self::Frequency(hz) => kiss::encode(cmd::FREQUENCY, &hz.to_be_bytes()),
            Self::Bandwidth(hz) => kiss::encode(cmd::BANDWIDTH, &hz.to_be_bytes()),
            Self::TxPower(dbm) => kiss::encode(cmd::TX_POWER, &[*dbm]),
            Self::SpreadingFactor(sf) => kiss::encode(cmd::SF, &[*sf]),
            Self::CodingRate(cr) => kiss::encode(cmd::CR, &[*cr]),
            Self::RadioOn => kiss::encode(cmd::RADIO_STATE, &[1]),
            Self::RadioOff => kiss::encode(cmd::RADIO_STATE, &[0]),
            Self::Leave => kiss::encode(cmd::LEAVE, &[cmd::LEAVE_ARG]),
            Self::Data(d) => kiss::encode(cmd::DATA, d),
        }
    }
}

/// Errors the firmware reports (`CMD_ERROR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError {
    InitRadio,
    TxFailed,
    EepromLocked,
    QueueFull,
    MemoryLow,
    ModemTimeout,
    Other(u8),
}

impl DeviceError {
    fn from_code(c: u8) -> Self {
        match c {
            0x01 => Self::InitRadio,
            0x02 => Self::TxFailed,
            0x03 => Self::EepromLocked,
            0x04 => Self::QueueFull,
            0x05 => Self::MemoryLow,
            0x06 => Self::ModemTimeout,
            c => Self::Other(c),
        }
    }

    /// Whether the error concerns one frame only, so the device goes on
    /// working: a full queue or a failed transmission, what a busy or
    /// jammed channel causes. The frame is lost, and the link's ARQ sends
    /// it again. The others mean the device is broken or unconfigured.
    pub fn transient(self) -> bool {
        matches!(self, Self::TxFailed | Self::QueueFull)
    }
}

/// Device-to-host events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Detected,
    Firmware {
        major: u8,
        minor: u8,
    },
    Platform(u8),
    Mcu(u8),
    Frequency(u32),
    Bandwidth(u32),
    TxPower(u8),
    SpreadingFactor(u8),
    CodingRate(u8),
    RadioState(u8),
    /// RSSI of the next packet, dBm.
    Rssi(i16),
    /// SNR of the next packet, in quarter dB.
    Snr(i8),
    Data(Vec<u8>),
    Ready,
    StatRx(u32),
    StatTx(u32),
    Error(DeviceError),
    /// A frame this driver doesn't interpret (channel statistics, battery,
    /// temperature and the like), passed through unchanged.
    Other(Frame),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ParseError {
    #[error("command {cmd:#04x}: expected {expected} payload bytes, got {got}")]
    Length {
        cmd: u8,
        expected: usize,
        got: usize,
    },
    #[error("detect response {0:#04x} is not an RNode's")]
    NotRnode(u8),
    #[error("received packet of {0} bytes exceeds the firmware's {MAX_RECEIVED}-byte limit")]
    Oversize(usize),
}

fn exact<const N: usize>(f: &Frame) -> Result<[u8; N], ParseError> {
    f.payload
        .as_slice()
        .try_into()
        .map_err(|_| ParseError::Length {
            cmd: f.cmd,
            expected: N,
            got: f.payload.len(),
        })
}

/// Interpret one frame.
pub fn parse(f: Frame) -> Result<Event, ParseError> {
    Ok(match f.cmd {
        cmd::DATA => {
            if f.payload.len() > MAX_RECEIVED {
                return Err(ParseError::Oversize(f.payload.len()));
            }
            Event::Data(f.payload)
        }
        cmd::DETECT => match exact::<1>(&f)? {
            [cmd::DETECT_RESP] => Event::Detected,
            [b] => return Err(ParseError::NotRnode(b)),
        },
        cmd::FW_VERSION => {
            let [major, minor] = exact(&f)?;
            Event::Firmware { major, minor }
        }
        cmd::PLATFORM => Event::Platform(exact::<1>(&f)?[0]),
        cmd::MCU => Event::Mcu(exact::<1>(&f)?[0]),
        cmd::FREQUENCY => Event::Frequency(u32::from_be_bytes(exact(&f)?)),
        cmd::BANDWIDTH => Event::Bandwidth(u32::from_be_bytes(exact(&f)?)),
        cmd::TX_POWER => Event::TxPower(exact::<1>(&f)?[0]),
        cmd::SF => Event::SpreadingFactor(exact::<1>(&f)?[0]),
        cmd::CR => Event::CodingRate(exact::<1>(&f)?[0]),
        cmd::RADIO_STATE => Event::RadioState(exact::<1>(&f)?[0]),
        cmd::STAT_RSSI => Event::Rssi(i16::from(exact::<1>(&f)?[0]) - RSSI_OFFSET),
        cmd::STAT_SNR => Event::Snr(i8::from_be_bytes(exact(&f)?)),
        cmd::STAT_RX => Event::StatRx(u32::from_be_bytes(exact(&f)?)),
        cmd::STAT_TX => Event::StatTx(u32::from_be_bytes(exact(&f)?)),
        cmd::READY => Event::Ready,
        cmd::ERROR => Event::Error(DeviceError::from_code(exact::<1>(&f)?[0])),
        _ => Event::Other(f),
    })
}

/// A received radio packet with the signal report the firmware sent just
/// before it.
///
/// The report is usually this packet's, but not guaranteed to be: on
/// NRF52 boards the firmware queues received packets and reports its most
/// recent signal values when it hands each one over, so if two arrive
/// before it drains its queue, the first can carry the second's values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub data: Vec<u8>,
    /// dBm, if the firmware sent a report before this packet.
    pub rssi: Option<i16>,
    /// Quarter dB, if the firmware sent a report before this packet.
    pub snr_qdb: Option<i8>,
}

impl Packet {
    pub fn snr_db(&self) -> Option<f32> {
        self.snr_qdb.map(|q| f32::from(q) / 4.0)
    }
}

/// What the device sent, as the host sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    Packet(Packet),
    Event(Event),
    /// A frame that could not be decoded or interpreted. It is reported,
    /// never repaired.
    Malformed(MalformedFrame),
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MalformedFrame {
    #[error(transparent)]
    Decode(#[from] DecodeError),
    #[error(transparent)]
    Parse(#[from] ParseError),
}

/// Receive side of the protocol, sans-IO.
#[derive(Debug, Default)]
pub struct Session {
    decoder: Decoder,
    rssi: Option<i16>,
    snr: Option<i8>,
}

impl Session {
    /// Feed received bytes; complete items are appended to `out`.
    pub fn push(&mut self, bytes: &[u8], out: &mut Vec<Incoming>) {
        let mut frames = Vec::new();
        self.decoder.push(bytes, &mut frames);
        for f in frames {
            let item = match f
                .map_err(MalformedFrame::from)
                .and_then(|f| parse(f).map_err(MalformedFrame::from))
            {
                Ok(Event::Rssi(r)) => {
                    self.rssi = Some(r);
                    continue;
                }
                Ok(Event::Snr(s)) => {
                    self.snr = Some(s);
                    continue;
                }
                // A signal report belongs to the packet right after it only.
                Ok(Event::Data(data)) => Incoming::Packet(Packet {
                    data,
                    rssi: self.rssi.take(),
                    snr_qdb: self.snr.take(),
                }),
                Ok(ev) => Incoming::Event(ev),
                Err(e) => {
                    self.rssi = None;
                    self.snr = None;
                    Incoming::Malformed(e)
                }
            };
            out.push(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kiss::{FEND, FESC, TFEND};

    fn session(bytes: &[u8]) -> Vec<Incoming> {
        let mut s = Session::default();
        let mut out = Vec::new();
        s.push(bytes, &mut out);
        out
    }

    /// Byte-for-byte what RNS 1.6's RNodeInterface writes for the same
    /// settings (915 MHz is 0x3689CAC0: its last byte must be escaped).
    #[test]
    fn config_commands_match_rns_bytes() {
        let cfg = RadioConfig {
            frequency_hz: 915_000_000,
            bandwidth_hz: 125_000,
            tx_power_dbm: 0,
            spreading_factor: 9,
            coding_rate: 5,
        };
        cfg.validate().unwrap();
        let wire: Vec<Vec<u8>> = cfg.commands().iter().map(Command::encode).collect();
        assert_eq!(
            wire,
            [
                vec![FEND, 0x01, 0x36, 0x89, 0xCA, FESC, TFEND, FEND],
                vec![FEND, 0x02, 0x00, 0x01, 0xE8, 0x48, FEND],
                vec![FEND, 0x03, 0x00, FEND],
                vec![FEND, 0x04, 0x09, FEND],
                vec![FEND, 0x05, 0x05, FEND],
            ]
        );
        assert_eq!(Command::RadioOn.encode(), [FEND, 0x06, 0x01, FEND]);
        assert_eq!(Command::Leave.encode(), [FEND, 0x0A, 0xFF, FEND]);
        assert_eq!(Command::Detect.encode(), [FEND, 0x08, 0x73, FEND]);
    }

    #[test]
    fn config_ranges() {
        let ok = RadioConfig {
            frequency_hz: 915_000_000,
            bandwidth_hz: 125_000,
            tx_power_dbm: 0,
            spreading_factor: 9,
            coding_rate: 5,
        };
        let bad = |f: fn(&mut RadioConfig)| {
            let mut c = ok;
            f(&mut c);
            c.validate().unwrap_err()
        };
        assert_eq!(
            bad(|c| c.bandwidth_hz = 7_799),
            ConfigError::Bandwidth(7_799)
        );
        assert_eq!(bad(|c| c.tx_power_dbm = 38), ConfigError::TxPower(38));
        assert_eq!(
            bad(|c| c.spreading_factor = 4),
            ConfigError::SpreadingFactor(4)
        );
        assert_eq!(
            bad(|c| c.spreading_factor = 13),
            ConfigError::SpreadingFactor(13)
        );
        assert_eq!(bad(|c| c.coding_rate = 9), ConfigError::CodingRate(9));
        assert_eq!(bad(|c| c.frequency_hz = 0), ConfigError::Frequency(0));
        assert_eq!(
            bad(|c| c.frequency_hz = 136_999_999),
            ConfigError::Frequency(136_999_999)
        );
        assert_eq!(
            bad(|c| c.frequency_hz = 3_000_000_001),
            ConfigError::Frequency(3_000_000_001)
        );
    }

    #[test]
    fn signal_report_attaches_to_the_next_packet_only() {
        let mut wire = kiss::encode(cmd::STAT_RSSI, &[102]); // -55 dBm
        wire.extend(kiss::encode(cmd::STAT_SNR, &[0xD6])); // -42 qdB = -10.5 dB
        wire.extend(kiss::encode(cmd::DATA, b"one"));
        wire.extend(kiss::encode(cmd::DATA, b"two"));
        assert_eq!(
            session(&wire),
            [
                Incoming::Packet(Packet {
                    data: b"one".to_vec(),
                    rssi: Some(-55),
                    snr_qdb: Some(-42),
                }),
                Incoming::Packet(Packet {
                    data: b"two".to_vec(),
                    rssi: None,
                    snr_qdb: None,
                }),
            ]
        );
    }

    #[test]
    fn a_malformed_frame_clears_a_pending_signal_report() {
        let mut wire = kiss::encode(cmd::STAT_RSSI, &[102]);
        wire.extend([FEND, cmd::DATA, FESC, 0x00, FEND]);
        wire.extend(kiss::encode(cmd::DATA, b"x"));
        let out = session(&wire);
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(matches!(out[0], Incoming::Malformed(_)));
        assert_eq!(
            out[1],
            Incoming::Packet(Packet {
                data: b"x".to_vec(),
                rssi: None,
                snr_qdb: None,
            })
        );
    }

    #[test]
    fn device_replies_parse() {
        let mut wire = kiss::encode(cmd::DETECT, &[cmd::DETECT_RESP]);
        wire.extend(kiss::encode(cmd::FW_VERSION, &[1, 86]));
        wire.extend(kiss::encode(cmd::FREQUENCY, &915_000_000u32.to_be_bytes()));
        wire.extend(kiss::encode(cmd::ERROR, &[0x02]));
        wire.extend(kiss::encode(cmd::READY, &[]));
        wire.extend(kiss::encode(0x29, &[140]));
        assert_eq!(
            session(&wire),
            [
                Incoming::Event(Event::Detected),
                Incoming::Event(Event::Firmware {
                    major: 1,
                    minor: 86
                }),
                Incoming::Event(Event::Frequency(915_000_000)),
                Incoming::Event(Event::Error(DeviceError::TxFailed)),
                Incoming::Event(Event::Ready),
                Incoming::Event(Event::Other(Frame {
                    cmd: 0x29,
                    payload: vec![140]
                })),
            ]
        );
    }

    /// Only the errors a busy or jammed channel causes leave the device
    /// working (security review M1).
    #[test]
    fn queue_and_tx_errors_are_transient() {
        let transient: Vec<u8> = (0..=255u8)
            .filter(|c| DeviceError::from_code(*c).transient())
            .collect();
        assert_eq!(transient, [0x02, 0x04], "TxFailed and QueueFull only");
    }

    #[test]
    fn wrong_lengths_and_foreign_devices_are_reported() {
        let mut wire = kiss::encode(cmd::FREQUENCY, &[1, 2, 3]);
        wire.extend(kiss::encode(cmd::DETECT, &[0x00]));
        wire.extend(kiss::encode(cmd::DATA, &[0; MAX_RECEIVED]));
        wire.extend(kiss::encode(cmd::DATA, &[0; MAX_RECEIVED + 1]));
        assert_eq!(
            session(&wire),
            [
                Incoming::Malformed(MalformedFrame::Parse(ParseError::Length {
                    cmd: cmd::FREQUENCY,
                    expected: 4,
                    got: 3
                })),
                Incoming::Malformed(MalformedFrame::Parse(ParseError::NotRnode(0x00))),
                // Received split packets up to the firmware's limit are passed on.
                Incoming::Packet(Packet {
                    data: vec![0; MAX_RECEIVED],
                    rssi: None,
                    snr_qdb: None,
                }),
                Incoming::Malformed(MalformedFrame::Parse(ParseError::Oversize(
                    MAX_RECEIVED + 1
                ))),
            ]
        );
    }
}
