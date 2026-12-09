//! Canonical base64url (RFC 4648 §5) without padding (SPEC §5): decoding rejects
//! padding, characters outside the alphabet and non-zero trailing bits, so every byte
//! string has exactly one accepted text form.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum B64Error {
    #[error("not canonical unpadded base64url")]
    Invalid,
    #[error("decoded value has the wrong length")]
    Length,
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode(text: &str) -> Result<Vec<u8>, B64Error> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| B64Error::Invalid)
}

/// Decodes exactly 32 bytes (nonces, tokens, proofs, the discovery secret).
pub fn decode_32(text: &str) -> Result<[u8; 32], B64Error> {
    if text.len() != 43 {
        return Err(B64Error::Length);
    }
    decode(text)?.try_into().map_err(|_| B64Error::Length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_canonical_form() {
        let bytes = [0xffu8; 32];
        let text = encode(&bytes);
        assert_eq!(text.len(), 43);
        assert_eq!(decode_32(&text), Ok(bytes));
        assert_eq!(
            encode(&[0u8; 32]),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
    }

    #[test]
    fn rejects_padding_alphabet_and_trailing_bits() {
        let zero = encode(&[0u8; 32]);
        assert_eq!(decode_32(&format!("{zero}=")), Err(B64Error::Length));
        assert_eq!(decode("AA=="), Err(B64Error::Invalid));
        assert_eq!(decode("A+8"), Err(B64Error::Invalid), "standard alphabet");
        assert_eq!(decode("A/8"), Err(B64Error::Invalid), "standard alphabet");
        // 'B' as the last of 43 chars leaves a non-zero trailing bit.
        let trailing = format!("{}B", &zero[..42]);
        assert_eq!(decode_32(&trailing), Err(B64Error::Invalid));
        assert_eq!(decode_32(&zero[..42]), Err(B64Error::Length));
        assert_eq!(decode(" AAA"), Err(B64Error::Invalid));
    }
}
