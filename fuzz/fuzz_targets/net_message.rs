//! `NetMessage::decode` (spec/net.md) on arbitrary bytes, plus kind-specific
//! payload decoders.
//!
//! - Never panics.
//! - The decoder is strict, so the encoding is canonical: anything it
//!   accepts re-encodes to exactly the input bytes.
//! - Header helpers (`kind_of`, `dest_of`, `compact_cap_ref`, `header_len`)
//!   agree with the decoded message.
//! - Each kind's payload decoder (`Revocation`, `NetRevocation`, `LinkHello`,
//!   `Announce`, `SeqnoRequest`, `WithdrawBatch`, `Subscribe`) obeys the same
//!   canonical roundtrip rule.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_core::NodeId;
use mesh_core::msg::{
    Announce, Crypto, Kind, LinkHello, MAX_ANNOUNCE_LEN, NetMessage, NetRevocation, PUB_LEN,
    Revocation, SIG_LEN, SeqnoRequest, Subscribe, WithdrawBatch,
};

const ORIGINATION: [u8; PUB_LEN] = [0xAA; PUB_LEN];

/// Minimal `Crypto` for decoding: `NetMessage::decode` only derives `src`
/// from the public key via `node_id_of` and never verifies signatures.
struct FuzzCrypto;

impl Crypto for FuzzCrypto {
    fn verify(&self, _: &[u8; PUB_LEN], _: &[u8], _: &[u8], _: &[u8; SIG_LEN]) -> bool {
        false
    }

    fn node_id_of(&self, public: &[u8; PUB_LEN]) -> NodeId {
        NodeId(public[..16].try_into().expect("16 of 32 bytes"))
    }
}

fuzz_target!(|data: &[u8]| {
    let compact = NetMessage::pub_omitted(data);
    let Ok(m) = NetMessage::decode(data, &FuzzCrypto) else {
        return;
    };
    let again = if compact {
        m.encode_without_pub()
    } else {
        m.encode()
    }
    .expect("a decoded message re-encodes");
    assert_eq!(again, data, "decode -> encode changed the bytes");
    assert_eq!(
        NetMessage::decode(&again, &FuzzCrypto).expect("re-decodes"),
        m
    );
    assert_eq!(NetMessage::kind_of(data), Some(m.kind));
    if compact {
        assert_eq!(NetMessage::dest_of(data), None);
        assert_eq!(NetMessage::compact_cap_ref(data), m.cap_ref);
    } else {
        assert_eq!(NetMessage::dest_of(data), Some(m.dest));
        assert_eq!(NetMessage::compact_cap_ref(data), None);
    }
    // CompactRef omits dest (16 B) and auth.public (32 B) from `header_len()`.
    let expected_header = if compact {
        m.header_len() - 16 - PUB_LEN
    } else {
        m.header_len()
    };
    assert_eq!(again.len(), expected_header + m.payload.len());

    match m.kind {
        Kind::Revoke => {
            if let Ok(r) = Revocation::decode(&m.payload) {
                assert_eq!(r.encode(), m.payload, "revocation roundtrip");
            }
        }
        Kind::NetRevoke => {
            if let Ok(nr) = NetRevocation::decode(&m.payload) {
                assert_eq!(nr.encode(), m.payload, "net revocation roundtrip");
            }
        }
        Kind::LinkHello => {
            let subject = m.auth.as_ref().map_or([0x55; PUB_LEN], |a| a.public);
            if let Ok(h) = LinkHello::decode(&m.payload, &subject, &ORIGINATION) {
                assert_eq!(h.encode(), m.payload, "link hello roundtrip");
            }
        }
        Kind::Announce => {
            let decoded = Announce::decode(&m.payload);
            let from_msg = Announce::from_message(&m);
            if m.header_len() + m.payload.len() <= MAX_ANNOUNCE_LEN {
                assert_eq!(decoded.is_ok(), from_msg.is_ok());
            } else {
                assert!(from_msg.is_err());
            }
            if let Ok(a) = decoded {
                assert_eq!(
                    a.encode().expect("decoded announce re-encodes"),
                    m.payload,
                    "announce roundtrip"
                );
                assert_eq!(m.announce_metric(), Some(a.metric));
                let mut cloned = m.clone();
                let before = cloned.source_fields();
                cloned
                    .set_announce_metric(a.metric.wrapping_add(1))
                    .expect("announce has metric");
                assert_eq!(cloned.source_fields(), before);
            }
        }
        Kind::SeqnoRequest => {
            if let Ok(s) = SeqnoRequest::decode(&m.payload) {
                assert_eq!(s.encode(), m.payload, "seqno request roundtrip");
            }
        }
        Kind::Withdraw => {
            if let Ok(w) = WithdrawBatch::decode(&m.payload) {
                assert_eq!(
                    w.encode().expect("decoded withdraw batch re-encodes"),
                    m.payload,
                    "withdraw batch roundtrip"
                );
            }
        }
        Kind::Subscribe => {
            if let Ok(sub) = Subscribe::decode(&m.payload) {
                assert_eq!(
                    sub.encode().expect("decoded subscribe re-encodes"),
                    m.payload,
                    "subscribe roundtrip"
                );
            }
        }
        Kind::Data | Kind::Prune => {}
    }
});
