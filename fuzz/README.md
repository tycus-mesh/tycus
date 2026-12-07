# Fuzz targets

Coverage-guided fuzzing (cargo-fuzz, libFuzzer) of the wire decoders and
stateful link/radio parsers that take bytes off the air or the wire. Its own
workspace, so the production build never needs nightly.

| Target | Decoder / state machine | Properties |
|---|---|---|
| `net_message` | `NetMessage::decode` + per-kind payload dispatch (spec/net.md) | no panic; canonical decode -> encode roundtrip; `kind_of`/`dest_of`/`compact_cap_ref`/`header_len`/`Announce::from_message` agree |
| `net_payloads` | `LinkHello`, `Announce`, `SeqnoRequest`, `NetRevocation`, `WithdrawBatch`, `Subscribe`, `Revocation`, `Capability`, `Credential`, `decode_chain`, `Host` | no panic; canonical decode -> encode roundtrip for every payload, credential, and host wire/text parser |
| `link_frame` | `Frame::decode`, `auth::open` (spec/link.md) | no panic; canonical decode -> encode roundtrip; what opens reseals to the same bytes |
| `stream_records` | `StreamDecoder` (length-prefixed records) | no panic; the same records or error however the stream is split into reads; records re-encode to the stream |
| `reassembly` | stateful `Reassembly` (`push`, `prune`, `chunk_matches`) | no panic; global and per-sender caps hold; `used()` matches live partials and drains to 0 on full prune; reassembled bytes and chunk hashes match |
| `arq` | stateful `Arq` (`start`, `on_frame`, `feedback`, `evaluate`, `next_round`, `replied`, `abort`, `prune`) | no panic; emitted frames decode and roundtrip within MTU; reassembly cap holds; `Eval` results are disjoint/consistent; `abort()` clears in-flight and backlog |
| `rnode_kiss` | `rnode::kiss::Decoder`, `kiss::encode` | no panic; chunk-split invariance (whole vs chunked vs byte-at-a-time); payload length respects `max_payload`; decoded frames roundtrip through `kiss::encode` |
| `rnode_session` | `rnode::protocol::Session`, `protocol::parse` | no panic; chunk-split invariance; received packets respect `MAX_RECEIVED` and have finite `snr_db()`; signal reports are consumed and known commands never fall through to `Event::Other` |

## Running

Needs a nightly toolchain and `cargo install cargo-fuzz`. From this
directory:

```sh
./seed.sh                                   # corpora from the test vectors (needs xxd)
cargo +nightly fuzz run net_message -- -max_total_time=300
cargo +nightly fuzz run net_payloads -- -max_total_time=300
cargo +nightly fuzz run link_frame -- -max_total_time=300
cargo +nightly fuzz run stream_records -- -max_total_time=300
cargo +nightly fuzz run reassembly -- -max_total_time=300
cargo +nightly fuzz run arq -- -max_total_time=300
cargo +nightly fuzz run rnode_kiss -- -max_total_time=300
cargo +nightly fuzz run rnode_session -- -max_total_time=300
```

`seed.sh` copies every valid and invalid vector from
`crates/mesh-core/tests/vectors.txt` and `crates/mesh-link/tests/vectors.txt`
into `corpus/<target>/`, along with starter seeds for the RNode and stateful
targets; the fuzzer adds what it finds there. Corpora and crash artifacts
(`artifacts/<target>/`) are not checked in. To replay a crash:

```sh
cargo +nightly fuzz run net_message artifacts/net_message/crash-<hash>
```

A crash that turns out to be a real bug gets a unit test next to the
decoder (as `header_len_counts_the_signature_without_a_capability` in
`crates/mesh-core/src/msg.rs` and `roundtrip_special_command_bytes` in
`crates/rnode/src/kiss.rs` did), so it is caught without nightly.

## In CI

Not run on pull requests. A good home is a scheduled job beside
`.forgejo/workflows/audit-weekly.yml` (weekly, on master), running each
target for a fixed time with a cached corpus volume. It needs a nightly
toolchain and cargo-fuzz in `ci/Dockerfile`, which pins only the stable
toolchain today.
