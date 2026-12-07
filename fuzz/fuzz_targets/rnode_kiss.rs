//! `rnode::kiss::Decoder` on an arbitrary byte stream, delivered in arbitrary
//! chunks.
//!
//! - Never panics.
//! - How the stream is cut into reads doesn't change the outcome: the exact
//!   same frames and errors come out in order whether fed whole, in chunks of
//!   `cut + 1`, or one byte at a time.
//! - Every decoded frame respects `max_payload`.
//! - Every decoded frame re-encodes (`kiss::encode`) and decodes back to the
//!   same frame.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rnode::kiss::{self, DecodeError, Decoder, Frame, MAX_FRAME};

fn check_with_cap(stream: &[u8], cut: usize, max_payload: usize) {
    let mut whole_dec = Decoder::new(max_payload);
    let mut whole = Vec::new();
    whole_dec.push(stream, &mut whole);

    let mut chunked_dec = Decoder::new(max_payload);
    let mut chunked = Vec::new();
    for part in stream.chunks(cut) {
        chunked_dec.push(part, &mut chunked);
    }
    assert_eq!(chunked, whole, "chunked decode differed from whole decode");

    let mut byte_dec = Decoder::new(max_payload);
    let mut by_byte = Vec::new();
    for b in stream {
        byte_dec.push(std::slice::from_ref(b), &mut by_byte);
    }
    assert_eq!(
        by_byte, whole,
        "byte-at-a-time decode differed from whole decode"
    );

    for item in whole {
        match item {
            Ok(Frame { cmd, payload }) => {
                assert!(
                    payload.len() <= max_payload,
                    "frame payload {} exceeded max {}",
                    payload.len(),
                    max_payload
                );
                let wire = kiss::encode(cmd, &payload);
                let mut rt_dec = Decoder::new(max_payload);
                let mut rt = Vec::new();
                rt_dec.push(&wire, &mut rt);
                assert_eq!(
                    rt,
                    vec![Ok(Frame { cmd, payload })],
                    "encode -> decode did not roundtrip"
                );
            }
            Err(DecodeError::TooLong { max, .. }) => {
                assert_eq!(max, max_payload);
            }
            Err(DecodeError::BadEscape { .. }) => {}
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&cut, stream)) = data.split_first() else {
        return;
    };
    let step = usize::from(cut) + 1;
    check_with_cap(stream, step, MAX_FRAME);
    check_with_cap(stream, step, 16);
    check_with_cap(stream, step, 0);
});
