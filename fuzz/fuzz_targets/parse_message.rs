//! `cargo-fuzz` target for `dns_wire::Message::decode` (Blueprint Section
//! 16: "the packet decoder must undergo continuous fuzz testing... the
//! fuzzer generates mutated, corrupted byte streams and feeds them to the
//! parser to ensure it fails gracefully without panicking or leaking
//! memory").
//!
//! This is the libFuzzer/nightly-toolchain harness; `crates/wire/tests/
//! proptest_decode.rs` is the stable-toolchain equivalent that always
//! runs under plain `cargo test` and is what this project's own CI-style
//! verification actually relies on, since a `cargo-fuzz` install (which
//! needs a nightly Rust toolchain) isn't assumed to be present.
//!
//! Run locally with:
//!   rustup toolchain install nightly
//!   cargo install cargo-fuzz
//!   cargo +nightly fuzz run parse_message -- -max_total_time=60

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = dns_wire::Message::decode(data);
});
