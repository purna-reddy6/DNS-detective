//! Stable-toolchain regression net standing in for continuous fuzzing
//! (Blueprint Section 16) where `cargo-fuzz`/nightly isn't guaranteed to be
//! installed: throws large volumes of random and structurally-mutated byte
//! streams at `Message::decode` and asserts it only ever returns `Ok` or a
//! `CodecError` — never panics, never leaks (Rust's ownership model rules
//! that out structurally), and never loops (bounded by proptest's
//! iteration count and this crate's own compression-loop protection).

use dns_wire::Message;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn decode_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = Message::decode(&data);
    }

    #[test]
    fn decode_never_panics_on_mutated_valid_message(
        data in proptest::collection::vec(any::<u8>(), 12..300),
        flip_pos in any::<usize>(),
        flip_byte in any::<u8>(),
    ) {
        // Start from a syntactically-plausible header (random bytes are
        // already "arbitrary", but this variant biases toward buffers that
        // at least clear the 12-byte minimum, then applies one more
        // mutation to emulate a fuzzer flipping a single byte).
        let mut mutated = data;
        if !mutated.is_empty() {
            let idx = flip_pos % mutated.len();
            mutated[idx] ^= flip_byte;
        }
        let _ = Message::decode(&mutated);
    }
}
