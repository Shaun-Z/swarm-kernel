//! The tests are built with optimisation (`[profile.test]` in the root `Cargo.toml`), and still
//! with the checks that only a build for development has. `cargo test --release` fails here.

#[cfg(test)]
mod tests {
    use std::hint::black_box;

    #[test]
    #[should_panic(expected = "attempt to add with overflow")]
    #[expect(clippy::arithmetic_side_effects, reason = "the overflow is the test")]
    fn an_overflow_panics() {
        black_box(black_box(u64::MAX) + black_box(1));
    }

    #[test]
    #[should_panic(expected = "a debug assertion")]
    fn a_debug_assertion_panics() {
        debug_assert!(black_box(false), "a debug assertion");
    }
}
