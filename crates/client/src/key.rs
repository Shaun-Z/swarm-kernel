//! The `retry_key` that the model sees is the `idempotency_key` of the kernel. A key belongs to
//! the member for days, so one that a model made up could hit an old message (decision D3).
//! Each key here is random and ends with a check, and no other one is accepted.

use std::fmt::Write as _;

use sha2::{Digest as _, Sha256};

const PREFIX: &str = "rk1_";
const RANDOM: usize = 32;

fn hex(bytes: &[u8]) -> String {
    let mut out = String::new();
    for b in bytes {
        // Writing to a string cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn check(random: &str) -> String {
    let digest = Sha256::digest(format!("swarm-kernel-client retry key 1 {random}"));
    hex(digest.get(..4).unwrap_or_default())
}

/// `None` when the system gives no random bytes.
pub fn new() -> Option<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).ok()?;
    let random = hex(&bytes);
    Some(format!("{PREFIX}{random}{}", check(&random)))
}

/// Whether a program with this code made the key, maybe before a restart. This keeps guesses
/// out; it is no protection against somebody who reads this file.
pub fn is_ours(key: &str) -> bool {
    key.strip_prefix(PREFIX)
        .and_then(|rest| rest.split_at_checked(RANDOM))
        .is_some_and(|(random, end)| {
            random
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                && end == check(random)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_key_of_this_code_is_accepted() {
        let key = new().unwrap();
        assert!(is_ours(&key));
        assert_ne!(new().unwrap(), key);
        for other in [
            "",
            "1",
            "rk1_",
            "rk1_é",
            &key.to_uppercase(),
            &key[..43],
            &format!("{key}0"),
        ] {
            assert!(!is_ours(other), "{other}");
        }
        for i in 4..key.len() {
            let mut other = key.clone().into_bytes();
            other[i] = if other[i] == b'0' { b'1' } else { b'0' };
            assert!(!is_ours(std::str::from_utf8(&other).unwrap()));
        }
    }
}
