//! Cursors that hide the number in them (SPEC §7.1, `audit.list` and `credential.list`): the
//! number counts the rows of every Swarm, so a client may not read or choose it.
//!
//! `mac` is HMAC-SHA-256(key, label 1 ‖ `tag` ‖ number) cut to 16 bytes, and the cursor is `mac` ‖
//! (number XOR HMAC-SHA-256(key, label 2 ‖ `mac`) cut to 8 bytes). The same number under the same tag gives
//! the same cursor, and nothing else can be told from one.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// `mac` and the masked number.
pub const LEN: usize = MAC + 8;
const MAC: usize = 16;
/// What the key is used for comes first in each input.
const TAGGED: &[u8] = b"swarm-kernel/sealed-cursor-mac/1";
const MASK: &[u8] = b"swarm-kernel/sealed-cursor-mask/1";

/// The key of one kernel process. It is in no output, also not in that of `Debug`.
#[derive(Clone)]
pub struct Key([u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl Key {
    pub const fn new(key: [u8; 32]) -> Self {
        Self(key)
    }

    fn mac(&self, parts: &[&[u8]]) -> Option<Hmac<Sha256>> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.0).ok()?;
        parts.iter().for_each(|p| mac.update(p));
        Some(mac)
    }

    fn masked(&self, mac: &[u8], number: [u8; 8]) -> Option<[u8; 8]> {
        let mask = self.mac(&[MASK, mac])?.finalize().into_bytes();
        let mut out = number;
        out.iter_mut().zip(mask).for_each(|(o, m)| *o ^= m);
        Some(out)
    }

    /// The cursor for `number` under `tag`. `None` never happens: HMAC takes a key of any length.
    pub fn seal(&self, tag: &[u8; 32], number: i64) -> Option<[u8; LEN]> {
        let number = number.to_be_bytes();
        let full = self.mac(&[TAGGED, tag, &number])?.finalize().into_bytes();
        let mut out = [0; LEN];
        let (mac, rest) = out.split_at_mut(MAC);
        mac.iter_mut().zip(full).for_each(|(o, b)| *o = b);
        rest.copy_from_slice(&self.masked(mac, number)?);
        Some(out)
    }

    /// The number of a cursor that [`Self::seal`] made under this `tag`; `None` for any other.
    pub fn open(&self, tag: &[u8; 32], cursor: &[u8]) -> Option<i64> {
        let cursor = <&[u8; LEN]>::try_from(cursor).ok()?;
        let (mac, masked) = cursor.split_at(MAC);
        let number = self.masked(mac, masked.try_into().ok()?)?;
        let expected = self.mac(&[TAGGED, tag, &number])?;
        expected.verify_truncated_left(mac).ok()?;
        Some(i64::from_be_bytes(number))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAG: [u8; 32] = [7; 32];

    #[test]
    fn opens_only_what_it_sealed() {
        let key = Key::new([1; 32]);
        for n in [i64::MIN, -1, 0, 1, 0x1337, i64::MAX] {
            let sealed = key.seal(&TAG, n).unwrap();
            assert_eq!(key.open(&TAG, &sealed), Some(n));
            assert_eq!(key.seal(&TAG, n).unwrap(), sealed);
            assert_eq!(key.open(&[8; 32], &sealed), None, "another tag");
            assert_eq!(Key::new([2; 32]).open(&TAG, &sealed), None, "another key");
            for at in 0..LEN {
                for bit in 0..8 {
                    let mut other = sealed;
                    other[at] ^= 1 << bit;
                    assert_eq!(key.open(&TAG, &other), None, "byte {at} bit {bit}");
                }
            }
            assert_eq!(key.open(&TAG, &sealed[..LEN - 1]), None);
            assert_eq!(key.open(&TAG, &[&sealed[..], &[0]].concat()), None);
        }
        assert_eq!(key.open(&TAG, &[]), None);
    }

    /// The masked parts of two cursors do not give away how far their numbers are apart.
    #[test]
    fn two_cursors_do_not_show_their_distance() {
        let key = Key::new([1; 32]);
        let masked = |n: i64| {
            let sealed = key.seal(&TAG, n).unwrap();
            i64::from_be_bytes(sealed[MAC..].try_into().unwrap())
        };
        for n in 1..200 {
            assert_ne!(masked(n) ^ masked(n + 1), n ^ (n + 1));
            assert_ne!(masked(n + 1).wrapping_sub(masked(n)), 1);
            assert_ne!(masked(n), n);
        }
    }

    #[test]
    fn debug_hides_the_key() {
        assert_eq!(format!("{:?}", Key::new([1; 32])), "Key(..)");
    }
}
