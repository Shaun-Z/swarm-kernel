//! What an operator reads to find out what happened (SPEC §7.1 `audit.list` and
//! `credential.list`, §12.3): rows as far as they can be read. A field that does not read as
//! what it should be is `None` and named in `damaged`. What is stored there is left out, because
//! it could be anything, also a token.

use crate::credential::CredentialState;
use crate::ids::{CredentialId, DeliveryId, Epoch, MemberId, SessionId, SwarmId};
use crate::traits::{Actor, PrincipalRef, StoreError, WallMs};

/// A stored credential.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShownCredential {
    pub credential_id: Option<CredentialId>,
    pub swarm: Option<SwarmId>,
    pub member: Option<MemberId>,
    pub session: Option<SessionId>,
    pub epoch: Option<Epoch>,
    /// Canonical JSON of a grant list, not checked here; `None` follows the member.
    pub ceiling: Option<Vec<u8>>,
    pub issued_by: Option<PrincipalRef>,
    /// The issuer reads as one, but no stored principal has that ID.
    pub issuer_unknown: bool,
    pub issued_at: Option<WallMs>,
    pub expires_at: Option<WallMs>,
    /// With its time and cause, or none of them.
    pub state: Option<CredentialState>,
    /// The damaged fields, by the names of `credential show`.
    pub damaged: Vec<&'static str>,
}

impl ShownCredential {
    /// Whether a list without the ended ones leaves it out: it has readably ended, or its time
    /// had passed at `now`.
    pub fn is_over(&self, now: WallMs) -> bool {
        over(self.state, self.expires_at, now)
    }
}

/// [`ShownCredential::is_over`] of the fields that it reads.
pub fn over(state: Option<CredentialState>, expires_at: Option<WallMs>, now: WallMs) -> bool {
    match state {
        Some(CredentialState::Live) => expires_at.is_some_and(|e| now.0 >= e.0),
        Some(_) => true,
        None => false,
    }
}

/// A page of the credentials of one Swarm, in the order of their numbers.
#[derive(Clone, Copy, Debug)]
pub struct CredentialPage {
    pub swarm: SwarmId,
    /// Also those that are stored as anything but live, or whose time had passed at `now`.
    pub all: bool,
    pub now: WallMs,
    /// Only those with a higher number.
    pub after: Option<i64>,
    pub limit: usize,
}

/// A stored audit event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownEvent {
    /// Counts the events of the whole ledger, so it is for the owner of the ledger only.
    pub number: i64,
    pub at: Option<WallMs>,
    /// `None` for an event of no Swarm too; then `damaged` does not name it.
    pub swarm: Option<SwarmId>,
    /// As [`Self::swarm`].
    pub delivery: Option<DeliveryId>,
    pub kind: Option<String>,
    pub actor: Option<Actor>,
    pub detail: Option<String>,
    /// `detail` is longer than the page asked for.
    pub detail_truncated: bool,
    /// The damaged fields, by the names of `audit show`.
    pub damaged: Vec<&'static str>,
}

/// A page of audit events, the newest first.
#[derive(Clone, Copy, Debug)]
pub struct EventPage {
    /// Only events that say readably that they are of this Swarm. Without it all.
    pub swarm: Option<SwarmId>,
    /// Only those with a lower number.
    pub before: Option<i64>,
    pub limit: usize,
    /// The longest `detail` in bytes. A longer one is cut at a character boundary.
    pub detail: Option<usize>,
}

/// The longest kind of an event, in bytes.
const KIND: usize = 64;

/// Whether `text` has the form of the kind of an event: a small letter, and then small letters,
/// digits, dots, underscores and hyphens. It is a form and no list.
pub fn is_kind(text: &str) -> bool {
    text.len() <= KIND
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && (text.bytes()).all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

/// How many bytes behind a cut [`cut`] has to see: the rest of the longest character.
pub const BEHIND_CUT: usize = 3;

/// Cuts `text` after at most `limit` bytes at a character boundary. Of a longer text at least
/// the first `limit` + [`BEHIND_CUT`] bytes have to be here. `None` when what is shown, or the
/// character that the cut divides, is no UTF-8.
pub fn cut(text: &[u8], limit: usize) -> Option<&str> {
    let part = text.get(..limit).unwrap_or(text);
    match std::str::from_utf8(part) {
        Ok(whole) => Some(whole),
        // Only the last character is not complete here. It has to go on behind the cut.
        Err(e) if e.error_len().is_none() => {
            let (shown, divided) = text.split_at_checked(e.valid_up_to())?;
            let whole = match std::str::from_utf8(divided) {
                Ok(rest) => !rest.is_empty(),
                Err(e) => e.valid_up_to() > 0,
            };
            whole.then(|| std::str::from_utf8(shown).ok()).flatten()
        }
        Err(_) => None,
    }
}

/// The reads for an operator who looks for what happened. No damaged row hides itself or another
/// one, and nothing here tells the hash of a token.
pub trait ShownStore {
    /// # Errors
    /// Only when the rows cannot be read on, never for what is in one of them.
    fn event_page(&self, which: &EventPage) -> Result<Vec<ShownEvent>, StoreError>;

    /// Each credential with its number, which no other one of the ledger has.
    ///
    /// # Errors
    /// As [`Self::event_page`].
    fn credential_page(
        &self,
        which: &CredentialPage,
    ) -> Result<Vec<(i64, ShownCredential)>, StoreError>;

    /// Whether a live operator other than `operator` has a grant for `swarm`. At most one live
    /// operator has a Swarm (SPEC §12.2), so nobody can say then whose it is.
    ///
    /// # Errors
    /// As [`Self::event_page`].
    fn another_operator_has(
        &self,
        swarm: &SwarmId,
        operator: PrincipalRef,
    ) -> Result<bool, StoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_have_their_form() {
        for good in [
            "a",
            "message.admitted",
            "driver.attach.stale_worker",
            "a1.b_2-c",
        ] {
            assert!(is_kind(good), "{good}");
        }
        let long = "a".repeat(KIND + 1);
        for bad in [
            "", ".", ".a", "A", "aB", "a b", "1a", "_a", "-a", "a\n", "a/b", "é", &long,
        ] {
            assert!(!is_kind(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_cut_keeps_whole_characters() {
        assert_eq!(cut(b"abc", 3), Some("abc"));
        assert_eq!(cut(b"abcd", 3), Some("abc"));
        assert_eq!(cut("aé\u{1f600}z".as_bytes(), 2), Some("a"));
        assert_eq!(cut("aé\u{1f600}z".as_bytes(), 3), Some("aé"));
        for limit in 3..7 {
            assert_eq!(cut("aé\u{1f600}z".as_bytes(), limit), Some("aé"), "{limit}");
        }
        assert_eq!(cut("aé\u{1f600}z".as_bytes(), 7), Some("aé\u{1f600}"));
        // Not complete without a cut, or wrong in the middle: damage.
        assert_eq!(cut(&[b'a', 0xc3], 5), None);
        assert_eq!(cut(&[b'a', 0xff, b'b', b'c'], 3), None);
        // The cut divides what is no character, at each place.
        assert_eq!(cut(b"a\xc3(", 2), None);
        for (limit, bad) in [
            (2, &b"a\xf0A"[..]),
            (2, b"a\xf0\x9f"),
            (3, b"a\xf0\x9fAA"),
            (4, b"a\xf0\x9f\x98A"),
            (4, b"a\xf0\x9f\x98"),
            (2, b"a\xed\xa0\x80"),
        ] {
            assert_eq!(cut(bad, limit), None, "{bad:?} {limit}");
        }
        // What comes behind the divided character is not looked at.
        assert_eq!(cut(b"a\xc3\xa9\xff", 2), Some("a"));
    }
}
