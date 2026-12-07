//! KISS framing as RNode firmware uses it: `FEND cmd payload FEND`, with
//! `FEND` and `FESC` in the payload escaped as `FESC TFEND` and
//! `FESC TFESC`.
//!
//! The decoder is sans-IO: feed it bytes in whatever chunks the transport
//! delivers, and it yields complete frames. It never truncates: a frame
//! that breaks the rules is reported as an error and discarded whole.

use thiserror::Error;

pub const FEND: u8 = 0xC0;
pub const FESC: u8 = 0xDB;
pub const TFEND: u8 = 0xDC;
pub const TFESC: u8 = 0xDD;

/// Largest payload the decoder accepts. The firmware's largest reply is a
/// 1024-byte display read; radio data is at most
/// [`crate::protocol::MAX_RECEIVED`].
pub const MAX_FRAME: usize = 1024;

/// One decoded frame: the command byte and its unescaped payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub cmd: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum DecodeError {
    /// `FESC` followed by something other than `TFEND` or `TFESC`.
    #[error("invalid escape in frame for command {cmd:#04x}")]
    BadEscape { cmd: u8 },
    /// The payload exceeded the decoder's limit.
    #[error("frame for command {cmd:#04x} exceeds {max} bytes")]
    TooLong { cmd: u8, max: usize },
}

/// Encode one frame.
pub fn encode(cmd: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(FEND);
    for &b in std::iter::once(&cmd).chain(payload) {
        match b {
            FEND => out.extend_from_slice(&[FESC, TFEND]),
            FESC => out.extend_from_slice(&[FESC, TFESC]),
            _ => out.push(b),
        }
    }
    out.push(FEND);
    out
}

/// Streaming frame decoder.
#[derive(Debug)]
pub struct Decoder {
    max: usize,
    /// Inside a frame (a `FEND` has been seen). Bytes before the first
    /// `FEND` are line noise (boot output, a partial frame) and are dropped.
    in_frame: bool,
    escaped: bool,
    /// Command byte and payload so far (`buf[0]` is the command).
    buf: Vec<u8>,
    /// The frame in progress already broke a rule: discard it at its end.
    fault: Option<DecodeError>,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(MAX_FRAME)
    }
}

impl Decoder {
    pub fn new(max_payload: usize) -> Self {
        Self {
            max: max_payload,
            in_frame: false,
            escaped: false,
            buf: Vec::new(),
            fault: None,
        }
    }

    /// Feed `bytes`; complete frames (or the error that discarded them) are
    /// appended to `out` in order. Empty frames (`FEND FEND`, used as
    /// padding) produce nothing.
    pub fn push(&mut self, bytes: &[u8], out: &mut Vec<Result<Frame, DecodeError>>) {
        for &b in bytes {
            if b == FEND {
                if self.in_frame {
                    self.finish(out);
                }
                self.in_frame = true;
                continue;
            }
            if !self.in_frame || self.fault.is_some() {
                continue;
            }
            let byte = if self.escaped {
                self.escaped = false;
                match b {
                    TFEND => FEND,
                    TFESC => FESC,
                    _ => {
                        self.fault = Some(DecodeError::BadEscape { cmd: self.cmd() });
                        continue;
                    }
                }
            } else if b == FESC {
                self.escaped = true;
                continue;
            } else {
                b
            };
            // The command byte doesn't count towards the payload limit.
            if self.buf.len() > self.max {
                self.fault = Some(DecodeError::TooLong {
                    cmd: self.cmd(),
                    max: self.max,
                });
                continue;
            }
            self.buf.push(byte);
        }
    }

    fn cmd(&self) -> u8 {
        self.buf.first().copied().unwrap_or(0)
    }

    fn finish(&mut self, out: &mut Vec<Result<Frame, DecodeError>>) {
        // A frame that ends on a dangling FESC is malformed too.
        if self.escaped && self.fault.is_none() {
            self.fault = Some(DecodeError::BadEscape { cmd: self.cmd() });
        }
        let buf = std::mem::take(&mut self.buf);
        match self.fault.take() {
            Some(e) => out.push(Err(e)),
            None => {
                if let Some((&cmd, payload)) = buf.split_first() {
                    out.push(Ok(Frame {
                        cmd,
                        payload: payload.to_vec(),
                    }));
                }
            }
        }
        self.escaped = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_all(d: &mut Decoder, bytes: &[u8]) -> Vec<Result<Frame, DecodeError>> {
        let mut out = Vec::new();
        d.push(bytes, &mut out);
        out
    }

    fn frame(cmd: u8, payload: &[u8]) -> Result<Frame, DecodeError> {
        Ok(Frame {
            cmd,
            payload: payload.to_vec(),
        })
    }

    #[test]
    fn escapes_both_special_bytes() {
        assert_eq!(
            encode(0x00, &[1, FEND, 2, FESC, 3]),
            [FEND, 0x00, 1, FESC, TFEND, 2, FESC, TFESC, 3, FEND]
        );
    }

    #[test]
    fn roundtrip_every_byte_value() {
        let payload: Vec<u8> = (0..=255).collect();
        let mut d = Decoder::default();
        assert_eq!(
            decode_all(&mut d, &encode(0x00, &payload)),
            [frame(0x00, &payload)]
        );
    }

    #[test]
    fn roundtrip_special_command_bytes() {
        // Found by fuzz/rnode_kiss: Decoder unescapes the command byte too, so
        // encode must escape FEND/FESC in the command byte to roundtrip.
        let mut d = Decoder::default();
        for cmd in [FEND, FESC] {
            let wire = encode(cmd, &[1, FEND, FESC]);
            assert_eq!(decode_all(&mut d, &wire), [frame(cmd, &[1, FEND, FESC])]);
        }
    }

    #[test]
    fn frames_split_at_every_byte() {
        let payload = [FEND, FESC, 7, FESC, FEND];
        let mut wire = encode(0x00, &payload);
        wire.extend(encode(0x23, &[0x66]));
        let mut d = Decoder::default();
        let mut out = Vec::new();
        for b in &wire {
            d.push(std::slice::from_ref(b), &mut out);
        }
        assert_eq!(out, [frame(0x00, &payload), frame(0x23, &[0x66])]);
    }

    #[test]
    fn noise_before_first_fend_and_empty_frames_are_ignored() {
        let mut wire = b"boot garbage".to_vec();
        wire.extend([FEND, FEND, FEND]);
        wire.extend(encode(0x0F, &[]));
        let mut d = Decoder::default();
        assert_eq!(decode_all(&mut d, &wire), [frame(0x0F, &[])]);
    }

    #[test]
    fn bad_escape_discards_the_frame_and_recovers() {
        let mut wire = vec![FEND, 0x00, 1, FESC, 0x42, 2, FEND];
        wire.extend(encode(0x00, &[9]));
        let mut d = Decoder::default();
        assert_eq!(
            decode_all(&mut d, &wire),
            [Err(DecodeError::BadEscape { cmd: 0x00 }), frame(0x00, &[9])]
        );
    }

    #[test]
    fn dangling_escape_at_frame_end_is_an_error() {
        let mut d = Decoder::default();
        assert_eq!(
            decode_all(&mut d, &[FEND, 0x00, 1, FESC, FEND]),
            [Err(DecodeError::BadEscape { cmd: 0x00 })]
        );
    }

    #[test]
    fn oversize_frame_is_rejected_whole_not_truncated() {
        let mut d = Decoder::new(4);
        let mut wire = encode(0x00, &[1, 2, 3, 4]);
        wire.extend(encode(0x00, &[1, 2, 3, 4, 5]));
        wire.extend(encode(0x00, &[6]));
        assert_eq!(
            decode_all(&mut d, &wire),
            [
                frame(0x00, &[1, 2, 3, 4]),
                Err(DecodeError::TooLong { cmd: 0x00, max: 4 }),
                frame(0x00, &[6]),
            ]
        );
    }
}
