//! `Frame::decode` (spec/link.md) on arbitrary bytes, bare and behind the link
//! tag.
//!
//! - Never panics. `Frame::encode` panics on a malformed frame by design,
//!   so re-encoding everything the decoder accepts also checks that the
//!   decoder accepts nothing malformed.
//! - The decoder is strict, so the encoding is canonical: anything it
//!   accepts re-encodes to exactly the input bytes.
//! - `auth::open` never panics, whatever the length; what it accepts is
//!   what `seal` would have produced.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_link::Frame;
use mesh_link::auth::{LinkKey, TagLen, open, seal};

/// The key of `crates/mesh-link/tests/vectors.txt`, so the `sealed` seeds
/// open and the fuzzer starts past the tag.
const KEY: LinkKey = LinkKey([
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
]);

fuzz_target!(|data: &[u8]| {
    frame(data);
    if let Some(inner) = open(&KEY, TagLen::RADIO, data) {
        assert_eq!(seal(&KEY, TagLen::RADIO, inner.to_vec()), data);
        frame(inner);
    }
});

fn frame(b: &[u8]) {
    let Ok(f) = Frame::decode(b) else {
        return;
    };
    let again = f.encode();
    assert_eq!(again, b, "decode -> encode changed the bytes");
    assert_eq!(Frame::decode(&again).expect("re-decodes"), f);
}
