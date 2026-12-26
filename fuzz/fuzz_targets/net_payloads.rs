//! Direct fuzzing of every `mesh-core` payload, credential, and host decoder
//! (spec/net.md, spec/enroll.md) on arbitrary bytes.
//!
//! - Never panics.
//! - Every decoder is strict, so anything it accepts re-encodes to the exact
//!   input bytes and re-decodes to an equal value.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_core::Host;
use mesh_core::cred::{self, Credential};
use mesh_core::msg::{
    Announce, Capability, LinkHello, NetRevocation, PUB_LEN, Revocation, SeqnoRequest, Subscribe,
    WithdrawBatch,
};

const SUBJECT: [u8; PUB_LEN] = [0x11; PUB_LEN];
const ORIGINATION: [u8; PUB_LEN] = [0x22; PUB_LEN];

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = LinkHello::decode(data, &SUBJECT, &ORIGINATION) {
        let again = h.encode();
        assert_eq!(again, data, "LinkHello decode -> encode changed bytes");
        assert_eq!(
            LinkHello::decode(&again, &SUBJECT, &ORIGINATION).expect("re-decodes"),
            h
        );
    }

    if let Ok(a) = Announce::decode(data) {
        let again = a.encode().expect("decoded Announce re-encodes");
        assert_eq!(again, data, "Announce decode -> encode changed bytes");
        assert_eq!(Announce::decode(&again).expect("re-decodes"), a);
        if let Some(compact) = a.gateway_cred {
            assert!(a.addr.is_some(), "gateway_cred without addr");
            let chain = cred::decode_chain_compact(&compact, 1, &SUBJECT, &ORIGINATION)
                .expect("decoded gateway_cred expands");
            assert_eq!(cred::encode_compact(&chain[0]), compact);
        }
    }

    if let Ok(s) = SeqnoRequest::decode(data) {
        let again = s.encode();
        assert_eq!(again, data, "SeqnoRequest decode -> encode changed bytes");
        assert_eq!(SeqnoRequest::decode(&again).expect("re-decodes"), s);
    }

    if let Ok(nr) = NetRevocation::decode(data) {
        let again = nr.encode();
        assert_eq!(again, data, "NetRevocation decode -> encode changed bytes");
        assert_eq!(NetRevocation::decode(&again).expect("re-decodes"), nr);
    }

    if let Ok(w) = WithdrawBatch::decode(data) {
        let again = w.encode().expect("decoded WithdrawBatch re-encodes");
        assert_eq!(again, data, "WithdrawBatch decode -> encode changed bytes");
        assert_eq!(WithdrawBatch::decode(&again).expect("re-decodes"), w);
    }

    if let Ok(sub) = Subscribe::decode(data) {
        let again = sub.encode().expect("decoded Subscribe re-encodes");
        assert_eq!(again, data, "Subscribe decode -> encode changed bytes");
        assert_eq!(Subscribe::decode(&again).expect("re-decodes"), sub);
    }

    if let Ok(r) = Revocation::decode(data) {
        let again = r.encode();
        assert_eq!(again, data, "Revocation decode -> encode changed bytes");
        assert_eq!(Revocation::decode(&again).expect("re-decodes"), r);
    }

    if let Ok(c) = Capability::decode(data) {
        let again = c.encode();
        assert_eq!(again, data, "Capability decode -> encode changed bytes");
        assert_eq!(Capability::decode(&again).expect("re-decodes"), c);
    }

    if let Ok(c) = Credential::decode(data) {
        let again = c.encode();
        assert_eq!(again, data, "Credential decode -> encode changed bytes");
        assert_eq!(Credential::decode(&again).expect("re-decodes"), c);
    }

    if let Ok(chain) = cred::decode_chain(data) {
        let again = cred::encode_chain(&chain);
        assert_eq!(again, data, "decode_chain -> encode_chain changed bytes");
        assert_eq!(cred::decode_chain(&again).expect("re-decodes"), chain);
    }

    if let Ok((host, consumed)) = Host::get(data) {
        assert!(consumed <= data.len());
        let mut again = Vec::new();
        Host::put(host.as_ref(), &mut again).expect("decoded Host re-encodes");
        assert_eq!(again, &data[..consumed], "Host::get -> Host::put mismatch");
        assert_eq!(Host::get(&again).expect("re-decodes"), (host, consumed));
    }

    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(host) = text.parse::<Host>()
    {
        let reparsed: Host = host.to_string().parse().expect("Display re-parses");
        assert_eq!(reparsed, host);
        let mut wire = Vec::new();
        Host::put(Some(&host), &mut wire).expect("parsed Host encodes");
        let (decoded, consumed) = Host::get(&wire).expect("wire Host decodes");
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, Some(host));
    }
});
