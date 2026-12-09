//! Crockford base32 for 128-bit identifiers (SPEC §2).
//!
//! An identifier body is exactly 26 uppercase characters. 26 × 5 = 130 bits, so the
//! first character carries only the top 3 bits and is always in `0..=7`. Decoding is
//! strict: lowercase, the excluded letters `I L O U`, the wrong length and a first
//! character above `7` are all rejected, so every value has exactly one encoding.

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Length of the base32 body of a 128-bit identifier.
pub const ID_BODY_LEN: usize = 26;

/// Encodes a 128-bit value as 26 Crockford base32 characters.
pub fn encode_u128(value: u128) -> String {
    let mut out = String::with_capacity(ID_BODY_LEN);
    // Most significant group first: shifts 125, 120, ..., 0.
    for group in (0..ID_BODY_LEN).rev() {
        let shift = u32::try_from(group).unwrap_or(0).wrapping_mul(5);
        let index = usize::try_from(value.wrapping_shr(shift) & 0x1f).unwrap_or(0);
        let ch = ALPHABET.get(index).copied().unwrap_or(b'0');
        out.push(char::from(ch));
    }
    out
}

/// Decodes exactly 26 canonical Crockford base32 characters into a 128-bit value.
pub fn decode_u128(text: &str) -> Option<u128> {
    if text.len() != ID_BODY_LEN {
        return None;
    }
    let mut value: u128 = 0;
    for (position, byte) in text.bytes().enumerate() {
        let digit = digit_value(byte)?;
        if position == 0 && digit > 7 {
            return None;
        }
        value = value.checked_mul(32)?.checked_add(u128::from(digit))?;
    }
    Some(value)
}

fn digit_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'A'..=b'H' => byte.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        b'J' | b'K' => byte.checked_sub(b'J').and_then(|v| v.checked_add(18)),
        b'M' | b'N' => byte.checked_sub(b'M').and_then(|v| v.checked_add(20)),
        b'P'..=b'T' => byte.checked_sub(b'P').and_then(|v| v.checked_add(22)),
        b'V'..=b'Z' => byte.checked_sub(b'V').and_then(|v| v.checked_add(27)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_extremes_and_samples() {
        for value in [
            0u128,
            1,
            31,
            32,
            u128::MAX,
            u128::MAX - 1,
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        ] {
            let text = encode_u128(value);
            assert_eq!(text.len(), ID_BODY_LEN);
            assert_eq!(decode_u128(&text), Some(value), "{text}");
        }
        assert_eq!(encode_u128(0), "00000000000000000000000000");
        assert_eq!(encode_u128(u128::MAX), "7ZZZZZZZZZZZZZZZZZZZZZZZZZ");
    }

    #[test]
    fn alphabet_maps_to_its_index() {
        for (index, ch) in ALPHABET.iter().enumerate() {
            assert_eq!(digit_value(*ch), Some(u8::try_from(index).unwrap()));
        }
    }

    #[test]
    fn rejects_non_canonical_text() {
        assert_eq!(decode_u128("7zzzzzzzzzzzzzzzzzzzzzzzzz"), None, "lowercase");
        assert_eq!(
            decode_u128("8ZZZZZZZZZZZZZZZZZZZZZZZZZ"),
            None,
            "first char above 7"
        );
        assert_eq!(decode_u128("0000000000000000000000000"), None, "25 chars");
        assert_eq!(decode_u128("000000000000000000000000000"), None, "27 chars");
        for bad in ['I', 'L', 'O', 'U', 'a', 'z', '-', ' '] {
            let text = format!("0000000000000000000000000{bad}");
            assert_eq!(decode_u128(&text), None, "{bad}");
        }
        assert_eq!(decode_u128("0000000000000000000000000Z"), Some(31));
    }
}
