//! Argon2id hashing of passphrases and recovery codes (SPEC §12.4 "Argon2id").
//!
//! Parameters m = 131,072 KiB, t = 3, p = 1 with a 16-byte random salt; a stored
//! hash below the floor (m ≥ 65,536 KiB, t ≥ 2), of another algorithm or version, or
//! that does not parse never verifies. Verification is the crate's constant-time
//! comparison. Hashing runs only in the CLI, never in `serve`.

use argon2::password_hash::phc::PasswordHash;
use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use swarm_kernel_core::traits::RandomSource;
use zeroize::Zeroizing;

pub const M_COST_KIB: u32 = 131_072;
pub const T_COST: u32 = 3;
pub const P_COST: u32 = 1;
pub const FLOOR_M_COST_KIB: u32 = 65_536;
pub const FLOOR_T_COST: u32 = 2;
pub const SALT_LEN: usize = 16;
/// Passphrase length in bytes of UTF-8 (SPEC §12.4).
pub const MIN_LEN: usize = 12;
pub const MAX_LEN: usize = 1024;
/// Recovery code: 20 random bytes, RFC 4648 base32 (32 characters) in groups of 4.
pub const RECOVERY_BYTES: usize = 20;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Why hashing failed (never because of the secret's content).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashError;

fn argon2(params: Params) -> Argon2<'static> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// The PHC string of `secret` under the default parameters and `salt`.
pub fn hash(secret: &[u8], salt: &[u8; SALT_LEN]) -> Result<String, HashError> {
    let params = Params::new(M_COST_KIB, T_COST, P_COST, None).map_err(|_| HashError)?;
    argon2(params)
        .hash_password_with_salt(secret, salt)
        .map(|h| h.to_string())
        .map_err(|_| HashError)
}

/// A fresh salt from the operating system.
pub fn salt(random: &dyn RandomSource) -> Result<[u8; SALT_LEN], HashError> {
    let mut s = [0u8; SALT_LEN];
    random.fill(&mut s).map_err(|_| HashError)?;
    Ok(s)
}

/// Whether `secret` matches `phc`. A hash that does not parse, names another
/// algorithm or version, or has parameters below the floor never matches.
pub fn verify(secret: &[u8], phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    if parsed.algorithm != argon2::ARGON2ID_IDENT || parsed.version != Some(0x13) {
        return false;
    }
    let Ok(params) = Params::try_from(&parsed) else {
        return false;
    };
    if params.m_cost() < FLOOR_M_COST_KIB || params.t_cost() < FLOOR_T_COST {
        return false;
    }
    argon2(params).verify_password(secret, &parsed).is_ok()
}

/// Spends the same work as a verification against a missing or corrupt record, so
/// every failure looks alike (SPEC §12.4 "the same message and the same audit
/// event").
pub fn verify_nothing(secret: &[u8]) {
    let _ = hash(secret, &[0u8; SALT_LEN]);
}

/// Checks the length rule: 12 to 1,024 bytes of UTF-8, not normalized.
pub fn acceptable(passphrase: &[u8]) -> Result<(), &'static str> {
    if std::str::from_utf8(passphrase).is_err() {
        return Err("the passphrase is not valid UTF-8");
    }
    if passphrase.len() < MIN_LEN {
        return Err("the passphrase must be at least 12 bytes");
    }
    if passphrase.len() > MAX_LEN {
        return Err("the passphrase must be at most 1,024 bytes");
    }
    Ok(())
}

/// A new recovery code in its display form (`XXXX-XXXX-…`, 8 groups).
pub fn recovery_code(random: &dyn RandomSource) -> Result<Zeroizing<String>, HashError> {
    let mut bytes = Zeroizing::new([0u8; RECOVERY_BYTES]);
    random.fill(bytes.as_mut()).map_err(|_| HashError)?;
    let plain = base32(bytes.as_ref());
    let mut out = Zeroizing::new(String::with_capacity(39));
    for (i, c) in plain.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    Ok(out)
}

/// The canonical form of a typed recovery code, which is what is hashed: upper
/// case, without separators or spaces.
pub fn normalize_recovery(typed: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        typed
            .iter()
            .filter(|b| !matches!(b, b'-' | b' ' | b'\t'))
            .map(u8::to_ascii_uppercase)
            .collect(),
    )
}

/// RFC 4648 base32 without padding of a whole number of 5-byte groups.
fn base32(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(32));
    for chunk in bytes.chunks(5) {
        let mut acc: u64 = 0;
        for b in chunk {
            acc = (acc << 8) | u64::from(*b);
        }
        for shift in [35u32, 30, 25, 20, 15, 10, 5, 0] {
            let index = usize::try_from((acc >> shift) & 31).unwrap_or(0);
            out.push(char::from(BASE32.get(index).copied().unwrap_or(b'A')));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(u8);
    impl RandomSource for Fixed {
        fn fill(&self, buf: &mut [u8]) -> Result<(), swarm_kernel_core::traits::RandomError> {
            buf.fill(self.0);
            Ok(())
        }
    }

    /// The pinned PHC string of a fixed passphrase and salt under the default
    /// parameters: the stored format cannot change unnoticed. Produced by this
    /// crate (argon2 0.6.0, whose own tests check RFC 9106 answers); no second
    /// implementation was available on the host to cross-check it.
    const PINNED: &str = "$argon2id$v=19$m=131072,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$fveSyp7Wk26yxSX5HWVh+q50BeKBgcBfxDyzd2BHZtw";

    #[test]
    fn the_stored_format_is_pinned() {
        let phc = hash(b"correct horse battery", b"saltsaltsaltsalt").unwrap();
        assert_eq!(phc, PINNED);
        assert!(verify(b"correct horse battery", PINNED));
    }

    #[test]
    fn verification_accepts_only_the_passphrase_and_sound_hashes() {
        let phc = hash(b"correct horse battery", b"saltsaltsaltsalt").unwrap();
        assert!(verify(b"correct horse battery", &phc));
        assert!(!verify(b"correct horse batterY", &phc));
        assert!(!verify(b"correct horse battery", "not a hash"));
        // A weakened row is corrupt, not accepted.
        let weak = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(32_768, 3, 1, None).unwrap(),
        )
        .hash_password_with_salt(b"correct horse battery", b"saltsaltsaltsalt")
        .unwrap()
        .to_string();
        assert!(!verify(b"correct horse battery", &weak));
        let argon2i = Argon2::new(
            Algorithm::Argon2i,
            Version::V0x13,
            Params::new(M_COST_KIB, T_COST, P_COST, None).unwrap(),
        )
        .hash_password_with_salt(b"correct horse battery", b"saltsaltsaltsalt")
        .unwrap()
        .to_string();
        assert!(!verify(b"correct horse battery", &argon2i));
    }

    #[test]
    fn length_rules() {
        assert!(acceptable(b"twelve bytes").is_ok());
        assert!(acceptable(b"eleven byte").is_err());
        assert!(acceptable(&[b'a'; 1024]).is_ok());
        assert!(acceptable(&[b'a'; 1025]).is_err());
        assert!(acceptable(b"\xff\xfe twelve bytes").is_err());
    }

    #[test]
    fn recovery_codes_are_grouped_base32_and_normalize_back() {
        let code = recovery_code(&Fixed(0)).unwrap();
        assert_eq!(&*code, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA");
        let code = recovery_code(&Fixed(0xff)).unwrap();
        assert_eq!(&*code, "7777-7777-7777-7777-7777-7777-7777-7777");
        assert_eq!(&*normalize_recovery(b"abcd-efgh ijkl"), b"ABCDEFGHIJKL");
        assert_eq!(&*base32(b"foobar\0\0\0\0"), "MZXW6YTBOIAAAAAA");
    }
}
