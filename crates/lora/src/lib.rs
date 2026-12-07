//! LoRa link model: airtime (Semtech AN1200.13), duty cycle, fragmentation
//! with selective retransmission over a lossy link, and SCHC-style MLS
//! header compression.

use anyhow::{Result, bail, ensure};
use rand::Rng;

/// LoRa PHY parameters plus the regulatory duty cycle.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Profile {
    pub name: &'static str,
    pub sf: u8,
    pub bw_hz: u32,
    /// Coding rate 4/(4+cr), cr in 1..=4.
    pub cr: u8,
    pub preamble: u16,
    pub explicit_header: bool,
    pub crc: bool,
    /// Max PHY payload per frame, bytes. The EU868 presets use the LoRaWAN
    /// application-payload caps for each data rate but model a raw LoRa link
    /// (no 13-byte LoRaWAN MAC overhead), i.e. a custom mesh/P2P protocol.
    pub max_payload: usize,
    /// Fraction of time the transmitter may be on (1.0 = unrestricted).
    pub duty_cycle: f64,
}

impl Profile {
    const fn eu868(name: &'static str, sf: u8, max_payload: usize) -> Self {
        Self {
            name,
            sf,
            bw_hz: 125_000,
            cr: 1,
            preamble: 8,
            explicit_header: true,
            crc: true,
            max_payload,
            duty_cycle: 0.01,
        }
    }

    /// Low data rate optimisation is mandated when a symbol exceeds 16 ms.
    pub fn low_data_rate_opt(&self) -> bool {
        self.symbol_ms() > 16.0
    }

    pub fn symbol_ms(&self) -> f64 {
        f64::from(1u32 << self.sf) / f64::from(self.bw_hz) * 1000.0
    }

    /// Time on air for one frame with a `payload`-byte PHY payload.
    pub fn airtime_ms(&self, payload: usize) -> f64 {
        let t_sym = self.symbol_ms();
        let t_preamble = (f64::from(self.preamble) + 4.25) * t_sym;
        let sf = f64::from(self.sf);
        let de = if self.low_data_rate_opt() { 1.0 } else { 0.0 };
        let ih = if self.explicit_header { 0.0 } else { 1.0 };
        let crc = if self.crc { 1.0 } else { 0.0 };
        let num = 8.0 * payload as f64 - 4.0 * sf + 28.0 + 16.0 * crc - 20.0 * ih;
        let den = 4.0 * (sf - 2.0 * de);
        let n_payload = 8.0 + ((num / den).ceil() * f64::from(self.cr + 4)).max(0.0);
        t_preamble + n_payload * t_sym
    }

    /// Mandatory silence after transmitting for `airtime_ms`.
    pub fn off_time_ms(&self, airtime_ms: f64) -> f64 {
        airtime_ms * (1.0 / self.duty_cycle - 1.0)
    }
}

pub const EU868_SF12: Profile = Profile::eu868("EU868 SF12/125 (51B, 1%)", 12, 51);
pub const EU868_SF9: Profile = Profile::eu868("EU868 SF9/125 (115B, 1%)", 9, 115);
pub const EU868_SF7: Profile = Profile::eu868("EU868 SF7/125 (222B, 1%)", 7, 222);
pub const RAW_SF12_255: Profile = Profile {
    name: "raw SF12/125 (255B, no duty cycle)",
    max_payload: 255,
    duty_cycle: 1.0,
    ..Profile::eu868("", 12, 255)
};

pub const PROFILES: [Profile; 4] = [EU868_SF12, EU868_SF9, EU868_SF7, RAW_SF12_255];

impl Profile {
    /// An RNode (RNode_Firmware) radio: explicit header, CRC, 255-byte frames,
    /// and a preamble of max(18, ceil(24 ms / symbol)) symbols
    /// (`LORA_PREAMBLE_SYMBOLS_MIN`, `LORA_PREAMBLE_TARGET_MS`). `cr` is the
    /// RNode coding rate 5..=8 (4/5..4/8). `duty_cycle` models an airtime
    /// limit (regulatory, or RNode `airtime_limit_long`).
    pub const fn rnode(name: &'static str, sf: u8, bw_hz: u32, cr: u8, duty_cycle: f64) -> Self {
        let sym_ns = (1u64 << sf) * 1_000_000_000 / bw_hz as u64;
        let target = 24_000_000u64.div_ceil(sym_ns);
        let preamble = if target < 18 { 18 } else { target as u16 };
        Self {
            name,
            sf,
            bw_hz,
            cr: cr - 4,
            preamble,
            explicit_header: true,
            crc: true,
            max_payload: 255,
            duty_cycle,
        }
    }

    /// Raw PHY bit rate as RNodeInterface reports it:
    /// SF * (4 / CR) / (2^SF / BW_kHz) * 1000.
    pub fn bitrate_bps(&self) -> f64 {
        let cr = f64::from(self.cr + 4);
        f64::from(self.sf) * (4.0 / cr)
            / (f64::from(1u32 << self.sf) / (f64::from(self.bw_hz) / 1000.0))
            * 1000.0
    }

    pub const fn with_duty_cycle(self, name: &'static str, duty_cycle: f64) -> Self {
        Self {
            name,
            duty_cycle,
            ..self
        }
    }
}

/// Common Reticulum RNode settings (125 kHz, CR 4/5), no airtime limit.
pub const RNODE_SF7: Profile = Profile::rnode("RNode SF7/125", 7, 125_000, 5, 1.0);
pub const RNODE_SF9: Profile = Profile::rnode("RNode SF9/125", 9, 125_000, 5, 1.0);
pub const RNODE_SF12: Profile = Profile::rnode("RNode SF12/125", 12, 125_000, 5, 1.0);
pub const RNODE_PROFILES: [Profile; 3] = [RNODE_SF7, RNODE_SF9, RNODE_SF12];

// ---- fragmentation ------------------------------------------------------

/// Per-fragment header: message id, fragment index, fragment count.
pub const FRAG_HEADER: usize = 3;

pub fn fragment(msg_id: u8, data: &[u8], max_payload: usize) -> Result<Vec<Vec<u8>>> {
    ensure!(max_payload > FRAG_HEADER, "frame too small");
    let chunk = max_payload - FRAG_HEADER;
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(chunk).collect()
    };
    let total = u8::try_from(chunks.len()).map_err(|_| {
        anyhow::anyhow!(
            "{} bytes needs {} fragments (> 255)",
            data.len(),
            chunks.len()
        )
    })?;
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut f = Vec::with_capacity(FRAG_HEADER + c.len());
            f.extend_from_slice(&[msg_id, i as u8, total]);
            f.extend_from_slice(c);
            f
        })
        .collect())
}

#[derive(Default)]
pub struct Reassembler {
    msg_id: Option<u8>,
    parts: Vec<Option<Vec<u8>>>,
}

impl Reassembler {
    pub fn push(&mut self, frame: &[u8]) -> Result<()> {
        ensure!(frame.len() >= FRAG_HEADER, "short frame");
        let (id, idx, total) = (frame[0], frame[1] as usize, frame[2] as usize);
        ensure!(total > 0 && idx < total, "fragment index out of range");
        match self.msg_id {
            None => {
                self.msg_id = Some(id);
                self.parts = vec![None; total];
            }
            Some(m) if m != id => bail!("fragment for message {id}, expected {m}"),
            Some(_) => ensure!(self.parts.len() == total, "fragment count changed"),
        }
        self.parts[idx] = Some(frame[FRAG_HEADER..].to_vec());
        Ok(())
    }

    /// True once any fragment has arrived (the receiver knows the count).
    pub fn started(&self) -> bool {
        self.msg_id.is_some()
    }

    pub fn missing(&self) -> Vec<usize> {
        (0..self.parts.len())
            .filter(|i| self.parts[*i].is_none())
            .collect()
    }

    pub fn finish(self) -> Result<Vec<u8>> {
        ensure!(
            self.started() && self.missing().is_empty(),
            "incomplete message"
        );
        Ok(self.parts.into_iter().flatten().flatten().collect())
    }
}

// ---- lossy transfer -----------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TransferStats {
    pub bytes: usize,
    pub fragments: usize,
    pub frames_sent: usize,
    pub rounds: usize,
    /// Sender's airtime (data frames).
    pub airtime_ms: f64,
    /// Receiver's airtime (one bitmap ACK per round).
    pub ack_airtime_ms: f64,
    /// Elapsed time including duty-cycle waits on both ends.
    pub wall_ms: f64,
}

/// Send `data` over a link losing each frame independently with probability
/// `loss`. After each round the receiver returns a bitmap of missing
/// fragments; the sender resends only those. ACK frames are also lossy; a lost
/// ACK makes the sender repeat the previous round's set.
pub fn transfer(
    p: &Profile,
    msg_id: u8,
    data: &[u8],
    loss: f64,
    rng: &mut impl Rng,
    max_rounds: usize,
) -> Result<(Vec<u8>, TransferStats)> {
    let frames = fragment(msg_id, data, p.max_payload)?;
    let mut rx = Reassembler::default();
    let mut to_send: Vec<usize> = (0..frames.len()).collect();
    let mut last_air = 0.0;
    let ack_len = FRAG_HEADER + frames.len().div_ceil(8);
    let mut st = TransferStats {
        bytes: data.len(),
        fragments: frames.len(),
        ..Default::default()
    };
    while !to_send.is_empty() {
        ensure!(st.rounds < max_rounds, "gave up after {max_rounds} rounds");
        st.rounds += 1;
        for &i in &to_send {
            let air = p.airtime_ms(frames[i].len());
            last_air = air;
            st.frames_sent += 1;
            st.airtime_ms += air;
            st.wall_ms += air + p.off_time_ms(air);
            if !rng.random_bool(loss) {
                rx.push(&frames[i])?;
            }
        }
        if !rx.started() {
            // Nothing arrived, so the receiver can't ACK; the sender times
            // out and repeats the round.
            continue;
        }
        let missing = rx.missing();
        let ack_air = p.airtime_ms(ack_len);
        st.ack_airtime_ms += ack_air;
        st.wall_ms += ack_air;
        if missing.is_empty() {
            // The final ACK may be lost too, but the receiver already has the
            // message; the sender's view doesn't change what was delivered.
            break;
        }
        if !rng.random_bool(loss) {
            to_send = missing;
        }
    }
    // The off-time after the last frame actually sent doesn't delay delivery.
    st.wall_ms -= p.off_time_ms(last_air);
    Ok((rx.finish()?, st))
}

// ---- SCHC-style MLS header compression -----------------------------------

/// Static context shared by both ends of a constrained link for one group.
#[derive(Clone, Debug)]
pub struct Context {
    pub id: u8,
    pub group_id: Vec<u8>,
    /// Receiver's current epoch, used to expand the truncated epoch.
    pub epoch: u64,
}

const MLS10: [u8; 2] = [0x00, 0x01];
const WF_PUBLIC: u16 = 1;
const WF_PRIVATE: u16 = 2;

fn read_varint(b: &[u8]) -> Result<(usize, usize)> {
    ensure!(!b.is_empty(), "truncated varint");
    let prefix = b[0] >> 6;
    let len = 1usize << prefix;
    ensure!(len <= 4 && b.len() >= len, "bad varint");
    let mut v = usize::from(b[0] & 0x3f);
    for x in &b[1..len] {
        v = (v << 8) | usize::from(*x);
    }
    Ok((v, len))
}

/// Compress an `MLSMessage`.
///
/// For PublicMessage/PrivateMessage the 2-byte version, 2-byte wire format,
/// length-prefixed group_id and 8-byte epoch become `[ctx, wf, epoch_lsb]`.
/// Other wire formats keep everything but version and wire format:
/// `[0xff, wf]`. Fails if the group id doesn't match the context.
pub fn compress(msg: &[u8], ctx: &Context) -> Result<Vec<u8>> {
    ensure!(
        msg.len() >= 4 && msg[..2] == MLS10,
        "not an MLS 1.0 message"
    );
    let wf = u16::from_be_bytes([msg[2], msg[3]]);
    ensure!(wf <= 0xfe, "wire format too large");
    if wf != WF_PUBLIC && wf != WF_PRIVATE {
        let mut out = vec![0xff, wf as u8];
        out.extend_from_slice(&msg[4..]);
        return Ok(out);
    }
    let (gid_len, n) = read_varint(&msg[4..])?;
    let gid_start = 4 + n;
    let epoch_start = gid_start + gid_len;
    ensure!(msg.len() >= epoch_start + 8, "truncated header");
    ensure!(
        msg[gid_start..epoch_start] == ctx.group_id[..],
        "group id not in context"
    );
    let epoch = u64::from_be_bytes(msg[epoch_start..epoch_start + 8].try_into()?);
    let mut out = vec![ctx.id, wf as u8, epoch as u8];
    out.extend_from_slice(&msg[epoch_start + 8..]);
    Ok(out)
}

pub fn decompress(c: &[u8], ctx: &Context) -> Result<Vec<u8>> {
    ensure!(c.len() >= 2, "short compressed message");
    let mut out = MLS10.to_vec();
    out.extend_from_slice(&u16::from(c[1]).to_be_bytes());
    if c[0] == 0xff {
        out.extend_from_slice(&c[2..]);
        return Ok(out);
    }
    ensure!(c[0] == ctx.id, "unknown context {}", c[0]);
    ensure!(c.len() >= 3, "short compressed header");
    ensure!(
        ctx.group_id.len() < 64,
        "group id too long for 1-byte varint"
    );
    out.push(ctx.group_id.len() as u8);
    out.extend_from_slice(&ctx.group_id);
    // Pick the epoch with matching low byte in [epoch-254, epoch+1].
    let lsb = u64::from(c[2]);
    let mut e = (ctx.epoch & !0xff) | lsb;
    if e > ctx.epoch.saturating_add(1) {
        e = e
            .checked_sub(256)
            .ok_or_else(|| anyhow::anyhow!("epoch underflow"))?;
    } else if e.saturating_add(254) < ctx.epoch {
        e = e
            .checked_add(256)
            .ok_or_else(|| anyhow::anyhow!("epoch overflow"))?;
    }
    out.extend_from_slice(&e.to_be_bytes());
    out.extend_from_slice(&c[3..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    fn close(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= tol
    }

    #[test]
    fn rnode_preamble_and_bitrate() {
        // 24 ms / 1.024 ms -> 24 symbols at SF7; SF9 and up hit the minimum.
        assert_eq!(RNODE_SF7.preamble, 24);
        assert_eq!(RNODE_SF9.preamble, 18);
        assert_eq!(RNODE_SF12.preamble, 18);
        assert!(close(RNODE_SF7.bitrate_bps(), 5468.75, 0.01));
        assert!(close(RNODE_SF12.bitrate_bps(), 292.97, 0.01));
    }

    #[test]
    fn airtime_matches_semtech_calculator() {
        // Reference values from the Semtech LoRa calculator, 125 kHz, CR 4/5,
        // 8-symbol preamble, explicit header, CRC on.
        assert!(close(EU868_SF7.airtime_ms(20), 56.576, 0.01));
        assert!(close(EU868_SF12.airtime_ms(51), 2465.792, 0.01));
        // SF9: 12.25*4.096 + (8 + ceil(928/36)*5)*4.096 = 615.424 ms
        assert!(close(EU868_SF9.airtime_ms(115), 615.424, 0.01));
        assert!(EU868_SF12.low_data_rate_opt());
        assert!(!EU868_SF9.low_data_rate_opt());
    }

    #[test]
    fn duty_cycle_off_time() {
        assert!(close(EU868_SF12.off_time_ms(1000.0), 99_000.0, 1e-6));
        assert!(close(RAW_SF12_255.off_time_ms(1000.0), 0.0, 1e-9));
    }

    #[test]
    fn fragment_roundtrip() {
        let data: Vec<u8> = (0..=255u8).cycle().take(1000).collect();
        let frames = fragment(7, &data, 51).unwrap();
        assert_eq!(frames.len(), 1000usize.div_ceil(48));
        assert!(frames.iter().all(|f| f.len() <= 51));
        let mut r = Reassembler::default();
        for f in frames.iter().rev() {
            r.push(f).unwrap();
        }
        assert_eq!(r.finish().unwrap(), data);
    }

    #[test]
    fn fragment_limit() {
        assert!(fragment(0, &vec![0; 48 * 255], 51).is_ok());
        assert!(fragment(0, &vec![0; 48 * 255 + 1], 51).is_err());
    }

    #[test]
    fn lossless_transfer_is_one_round() {
        let mut rng = ChaCha8Rng::seed_from_u64(1);
        let data = vec![0xab; 500];
        let (out, st) = transfer(&EU868_SF9, 1, &data, 0.0, &mut rng, 10).unwrap();
        assert_eq!(out, data);
        assert_eq!(st.rounds, 1);
        assert_eq!(st.frames_sent, st.fragments);
    }

    #[test]
    fn lossy_transfer_delivers_intact() {
        let mut rng = ChaCha8Rng::seed_from_u64(42);
        let data: Vec<u8> = (0..3000u32).map(|x| x as u8).collect();
        let (out, st) = transfer(&EU868_SF12, 9, &data, 0.3, &mut rng, 100).unwrap();
        assert_eq!(out, data);
        assert!(st.frames_sent > st.fragments);
        assert!(st.rounds > 1);
    }

    #[test]
    fn total_first_round_loss_is_retransmitted() {
        // Find a seed whose first draw loses the only frame.
        for seed in 0..1000 {
            let mut probe = ChaCha8Rng::seed_from_u64(seed);
            if !probe.random_bool(0.5) {
                continue;
            }
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let (out, st) = transfer(&EU868_SF7, 1, b"hello", 0.5, &mut rng, 100).unwrap();
            assert_eq!(out, b"hello");
            assert!(st.rounds >= 2);
            return;
        }
        panic!("no seed lost the first frame");
    }

    fn fake_private(gid: &[u8], epoch: u64, body: &[u8]) -> Vec<u8> {
        let mut m = vec![0, 1, 0, 2, gid.len() as u8];
        m.extend_from_slice(gid);
        m.extend_from_slice(&epoch.to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    #[test]
    fn compression_roundtrip_and_savings() {
        let ctx = Context {
            id: 3,
            group_id: b"abcdefgh".to_vec(),
            epoch: 300,
        };
        for (cur, epoch) in [
            (300u64, 299u64),
            (300, 300),
            (300, 301),
            (255, 256),
            (256, 255),
            (511, 512),
            (300, 46),
        ] {
            let ctx = Context {
                epoch: cur,
                ..ctx.clone()
            };
            let m = fake_private(&ctx.group_id, epoch, b"\x01payload");
            let c = compress(&m, &ctx).unwrap();
            assert_eq!(m.len() - c.len(), 18);
            assert_eq!(decompress(&c, &ctx).unwrap(), m);
        }
        // Non-framed wire formats (Welcome = 3) only lose version + wf.
        let w = [0, 1, 0, 3, 9, 9, 9];
        let c = compress(&w, &ctx).unwrap();
        assert_eq!(c, [0xff, 3, 9, 9, 9]);
        assert_eq!(decompress(&c, &ctx).unwrap(), w);
        // Wrong group is rejected rather than silently mangled.
        assert!(compress(&fake_private(b"zzzzzzzz", 1, b""), &ctx).is_err());
    }

    #[test]
    fn reassembler_and_decompress_reject_malformed_edge_cases() {
        let mut rx = Reassembler::default();
        // total == 0 or idx >= total must error WITHOUT mutating `started()`.
        assert!(rx.push(&[1, 0, 0]).is_err());
        assert!(!rx.started());
        assert!(rx.push(&[1, 2, 2]).is_err());
        assert!(!rx.started());

        // Decompress at u64::MAX must not panic on integer overflow.
        let ctx_max = Context {
            id: 3,
            group_id: b"abcdefgh".to_vec(),
            epoch: u64::MAX,
        };
        let m = fake_private(&ctx_max.group_id, u64::MAX, b"\x01x");
        let c = compress(&m, &ctx_max).unwrap();
        assert_eq!(decompress(&c, &ctx_max).unwrap(), m);
        // Low byte 0x00 wraps past u64::MAX and must return an error, not panic.
        assert!(decompress(&[3, WF_PRIVATE as u8, 0x00, 0x01], &ctx_max).is_err());
    }
}
