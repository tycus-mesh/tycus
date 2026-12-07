//! `StreamDecoder` (length-prefixed records on stream links) on an
//! arbitrary byte stream, delivered in arbitrary pieces.
//!
//! - Never panics.
//! - How the stream is cut into reads doesn't change the outcome: the same
//!   records come out, or an error is reached, as when it arrives in one
//!   read.
//! - Every record re-encodes (`StreamCodec`) to its bytes on the stream.
#![no_main]

use libfuzzer_sys::fuzz_target;
use mesh_link::{LinkCodec, StreamCodec, StreamDecoder};

fuzz_target!(|data: &[u8]| {
    // First byte: the read size (1 to 256); the rest is the stream.
    let Some((&cut, stream)) = data.split_first() else {
        return;
    };
    let whole = StreamDecoder::default().push(stream);

    let mut d = StreamDecoder::default();
    let mut pieces = Vec::new();
    let mut failed = false;
    for read in stream.chunks(usize::from(cut) + 1) {
        match d.push(read) {
            Ok(r) => pieces.extend(r),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }

    match whole {
        Ok(records) => {
            assert!(!failed, "a piecewise read failed where one read didn't");
            assert_eq!(pieces, records);
            let wire: Vec<u8> = records
                .iter()
                .flat_map(|r| {
                    StreamCodec
                        .encode(0, 0, 0, &[], r)
                        .expect("re-encodes")
                        .remove(0)
                })
                .collect();
            assert_eq!(wire, stream[..wire.len()]);
        }
        Err(_) => assert!(failed, "one read failed where piecewise reads didn't"),
    }
});
