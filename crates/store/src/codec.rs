//! Conversions between rows and core types. Anything that does not decode is an
//! integrity failure (`Corrupt`); SQLite errors map to typed store errors without
//! exposing SQL, paths or content.

use rusqlite::{ErrorCode, ffi};
use swarm_kernel_core::availability::Hold;
use swarm_kernel_core::binding::{DedupDomain, DeliveryDomain, LeaseSession};
use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
use swarm_kernel_core::ids::{BindingKind, DriverId, Handle, MessageId, PoolId, Seq};
use swarm_kernel_core::traits::{DeliveryRecord, DriverRef, PrincipalRef, StoreError, WallMs};

pub fn corrupt() -> StoreError {
    StoreError::corrupt()
}

/// A row that another row needs is not there.
pub fn missing() -> StoreError {
    StoreError::missing()
}

thread_local! {
    /// SQLite's number of the last failure that says nothing about the ledger. Only for the log: a
    /// store is used by one thread, and its errors do not say more.
    pub(crate) static LAST_FAILURE: std::cell::Cell<Option<i32>> = const { std::cell::Cell::new(None) };
}

/// Maps a SQLite error. Corruption is explicit; constraint violations are a lost
/// compare-and-set. What says nothing about the ledger is `Unavailable`, and the rest `Unplaced`.
pub fn sql_err(e: &rusqlite::Error) -> StoreError {
    match e {
        // The file system says that the file is broken, or that a part of it is missing.
        rusqlite::Error::SqliteFailure(f, _)
            if [
                ffi::SQLITE_IOERR_SHORT_READ,
                ffi::SQLITE_IOERR_DATA,
                ffi::SQLITE_IOERR_CORRUPTFS,
            ]
            .contains(&f.extended_code) =>
        {
            StoreError::Unplaced
        }
        rusqlite::Error::SqliteFailure(f, _) => match f.code {
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => StoreError::corrupt(),
            ErrorCode::ConstraintViolation => StoreError::Conflict,
            ErrorCode::DatabaseBusy
            | ErrorCode::DatabaseLocked
            | ErrorCode::OutOfMemory
            | ErrorCode::OperationInterrupted
            | ErrorCode::OperationAborted
            | ErrorCode::SystemIoFailure
            | ErrorCode::DiskFull
            | ErrorCode::CannotOpen
            | ErrorCode::FileLockingProtocolFailed
            | ErrorCode::PermissionDenied
            | ErrorCode::ReadOnly => {
                LAST_FAILURE.set(Some(f.extended_code));
                StoreError::Unavailable
            }
            _ => StoreError::Unplaced,
        },
        rusqlite::Error::FromSqlConversionFailure(..)
        | rusqlite::Error::IntegralValueOutOfRange(..)
        | rusqlite::Error::InvalidColumnType(..)
        | rusqlite::Error::Utf8Error(..) => StoreError::corrupt(),
        _ => StoreError::Unplaced,
    }
}

pub fn parse<T: std::str::FromStr>(text: &str) -> Result<T, StoreError> {
    text.parse().map_err(|_| StoreError::corrupt())
}

/// An empty text is a stored "none": no name of the protocol is empty.
pub(crate) fn some(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// A stored flag: exactly 0 or 1. Any other number is damage; read as `true`, a changed
/// one would still decide something.
pub struct Flag(pub bool);

impl rusqlite::types::FromSql for Flag {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        match value.as_i64()? {
            0 => Ok(Self(false)),
            1 => Ok(Self(true)),
            other => Err(rusqlite::types::FromSqlError::OutOfRange(other)),
        }
    }
}

/// How a column that holds a list says that there is none. A missing value is damage.
const NO_LIST: &[u8] = b"null";

pub fn list_text(list: Option<&[u8]>) -> &[u8] {
    list.unwrap_or(NO_LIST)
}

pub fn list_from(stored: Vec<u8>) -> Option<Vec<u8>> {
    (stored != NO_LIST).then_some(stored)
}

/// What the column `pool` holds for a member without one. It is no pool ID, and an empty or
/// missing value is damage: without a pool a member has no limit, so a lost one may not read so.
pub const NO_POOL: &str = "(none)";

pub fn pool_text(pool: Option<&PoolId>) -> &str {
    pool.map_or(NO_POOL, PoolId::as_str)
}

pub fn pool_from(stored: &str) -> Result<Option<PoolId>, StoreError> {
    if stored == NO_POOL {
        return Ok(None);
    }
    PoolId::parse(stored)
        .map(Some)
        .map_err(|_| StoreError::corrupt())
}

/// The kind that a new session is to get. It is never `none`, which only a session without a
/// driver has.
pub fn kind_from(stored: &str) -> Result<BindingKind, StoreError> {
    match BindingKind::parse(stored) {
        Ok(kind) if !kind.is_none() => Ok(kind),
        _ => Err(StoreError::corrupt()),
    }
}

/// A stored integer as `u64`; negative values are corruption.
pub fn uint(v: i64) -> Result<u64, StoreError> {
    match u64::try_from(v) {
        Ok(v) if v <= MAX_NUMBER => Ok(v),
        _ => Err(StoreError::corrupt()),
    }
}

/// The largest number the protocol can carry (SPEC §4). Nothing the kernel stores comes
/// near it, so a larger stored one is damage. It never gets as far as an answer, where
/// it could only fail as the kernel's own error.
pub const MAX_NUMBER: u64 = (1 << 53) - 1;

/// A `u64` for SQLite. One above [`MAX_NUMBER`] is refused: the kernel would take its own
/// row for damage ([`uint`]).
pub fn int(v: u64) -> Result<i64, StoreError> {
    if v > MAX_NUMBER {
        return Err(StoreError::Exhausted);
    }
    i64::try_from(v).map_err(|_| StoreError::Exhausted)
}

/// The stable text form of a principal (its prefixed ID).
pub fn principal(p: &PrincipalRef) -> String {
    p.to_string()
}

/// What a row says of its hold beside the two numbers.
pub fn hold_word(hold: Option<Hold>) -> &'static str {
    match hold {
        None => "never",
        Some(h) if h.remaining_ms.is_some() => "held",
        Some(_) => "released",
    }
}

pub struct Row;

impl Row {
    /// A `deliveries` row in `DELIVERY_COLUMNS` order, with `terminal_at` after them.
    pub fn delivery(r: &rusqlite::Row<'_>) -> Result<DeliveryRecord, StoreError> {
        let g = |e: rusqlite::Error| super::codec::sql_err(&e);
        let text = |i: usize| r.get::<_, String>(i).map_err(g);
        let num = |i: usize| r.get::<_, i64>(i).map_err(g).and_then(uint);
        let flag = |i: usize| r.get(i).map(|Flag(f)| f).map_err(g);
        let state = DeliveryState::parse(&text(6)?).ok_or(StoreError::corrupt())?;
        let optional = |i: usize| {
            r.get::<_, Option<i64>>(i)
                .map_err(g)
                .and_then(|v| v.map(uint).transpose())
        };
        let holder: Option<String> = r.get(10).map_err(g)?;
        let holder = match (holder, optional(14)?, optional(17)?) {
            (None, None, None) => None,
            (Some(h), Some(driver_epoch), Some(attach_epoch)) => Some(DriverRef {
                driver: parse::<DriverId>(&h)?,
                idempotent_deliver: flag(11)?,
                driver_epoch,
                attach_epoch,
            }),
            // Without its attachment no revocation would end the lease (SPEC §14.2).
            _ => return Err(StoreError::corrupt()),
        };
        let hold = match (optional(15)?, optional(16)?) {
            (None, None) => None,
            (remaining_ms, Some(end)) => Some(Hold {
                hard_end: WallMs(end),
                remaining_ms,
            }),
            (Some(_), None) => return Err(StoreError::corrupt()),
        };
        // A lost number would read as one more time to hold the message (SPEC §14.15).
        if text(26)? != hold_word(hold) {
            return Err(StoreError::corrupt());
        }
        let domain = match (
            r.get::<_, Option<String>>(18).map_err(g)?,
            r.get::<_, Option<String>>(19).map_err(g)?,
            r.get::<_, Option<String>>(20).map_err(g)?,
        ) {
            (Some(principal), Some(kind), Some(handle)) => Some(DedupDomain {
                principal: parse::<DriverId>(&principal)?,
                kind: BindingKind::parse(&kind).map_err(|_| StoreError::corrupt())?,
                handle: Handle::parse(&handle).map_err(|_| StoreError::corrupt())?,
            }),
            (None, None, None) => None,
            _ => return Err(StoreError::corrupt()),
        };
        // The lease's recipient session (Lead #224 B1): both columns or neither, and
        // only with a domain.
        let session = match (
            r.get::<_, Option<String>>(22).map_err(g)?,
            r.get::<_, Option<i64>>(23).map_err(g)?,
        ) {
            (Some(id), Some(epoch)) if domain.is_some() => Some(LeaseSession {
                session_id: parse(&id)?,
                epoch: uint(epoch)?,
            }),
            (None, None) => None,
            _ => return Err(StoreError::corrupt()),
        };
        let domain = DeliveryDomain {
            domain,
            session,
            stranded: flag(21)?,
        };
        let record = DeliveryRecord {
            delivery_id: parse(&text(0)?)?,
            message_id: MessageId {
                swarm: parse(&text(1)?)?,
                origin_node: parse(&text(2)?)?,
                origin_seq: Seq::new(num(3)?).map_err(|_| StoreError::corrupt())?,
            },
            sender: parse(&text(4)?)?,
            recipient: parse(&text(5)?)?,
            status: DeliveryStatus::new(state, flag(7)?),
            in_history: flag(24)?,
            exposed: flag(27)?,
            lease_epoch: num(8)?,
            lease_open: flag(9)?,
            lease_holder: holder,
            expires_at: WallMs(num(12)?),
            admission_order: num(13)?,
            hold,
            domain,
            withdrawn: flag(25)?,
        };
        // An open lease was issued (epoch above 0) and has not returned to `queued`,
        // which closes it (`lease_open_after`). It has its holder and its domain. A
        // `dispatching` delivery has an open lease, or nothing would end it.
        let lease_consistent = if record.lease_open {
            record.lease_epoch > 0
                && record.status.state != DeliveryState::Queued
                && record.lease_holder.is_some()
                && record.domain.domain.is_some()
        } else {
            record.status.state != DeliveryState::Dispatching
        };
        // Whatever was leased, shown or acknowledged is in history (SPEC §15.9).
        let history_consistent = record.in_history
            || (record.lease_epoch == 0
                && !record.exposed
                && record.status.state != DeliveryState::Consumed);
        // Stranding leaves `queued` and `dispatching` for good (SPEC §15.9).
        let strand_consistent = !record.domain.stranded
            || !matches!(
                record.status.state,
                DeliveryState::Queued | DeliveryState::Dispatching
            );
        // The time of the end comes with the end.
        let end_consistent = optional(28)?.is_some() == record.status.state.is_terminal();
        let withdrawn_consistent =
            !record.withdrawn || record.status.state == DeliveryState::HandedOff;
        if record.deadline().is_consistent()
            && end_consistent
            && lease_consistent
            && history_consistent
            && strand_consistent
            && withdrawn_consistent
        {
            Ok(record)
        } else {
            Err(StoreError::corrupt())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What says nothing about the ledger passes. Everything else may be damage, also a number
    /// that nobody knows yet.
    #[test]
    fn what_cannot_be_placed_may_be_damage() {
        let of = |code: i32| sql_err(&rusqlite::Error::SqliteFailure(ffi::Error::new(code), None));
        for passes in [
            ffi::SQLITE_BUSY,
            ffi::SQLITE_LOCKED,
            ffi::SQLITE_NOMEM,
            ffi::SQLITE_INTERRUPT,
            ffi::SQLITE_IOERR,
            ffi::SQLITE_IOERR_READ,
            ffi::SQLITE_FULL,
            ffi::SQLITE_CANTOPEN,
            ffi::SQLITE_PROTOCOL,
            ffi::SQLITE_PERM,
            ffi::SQLITE_READONLY,
        ] {
            assert!(of(passes).is_passing(), "{passes}: {:?}", of(passes));
        }
        for may_be_damage in [
            ffi::SQLITE_CORRUPT,
            ffi::SQLITE_NOTADB,
            ffi::SQLITE_IOERR_SHORT_READ,
            ffi::SQLITE_IOERR_DATA,
            ffi::SQLITE_IOERR_CORRUPTFS,
            ffi::SQLITE_ERROR,
            ffi::SQLITE_SCHEMA,
            ffi::SQLITE_MISMATCH,
            ffi::SQLITE_TOOBIG,
            199,
        ] {
            let got = of(may_be_damage);
            assert!(!got.is_passing(), "{may_be_damage}: {got:?}");
        }
    }

    #[test]
    fn a_member_without_a_pool_says_so() {
        let pool: PoolId = "codex".parse().unwrap();
        for some in [None, Some(&pool)] {
            assert_eq!(pool_from(pool_text(some)).unwrap().as_ref(), some);
        }
        // Without a pool there is no limit, so a lost value is never read as none.
        for lost in ["", " ", "null", "none", "(None)", "(none) "] {
            let read = pool_from(lost);
            assert!(!matches!(read, Ok(None)), "{lost:?}");
        }
        assert!(pool_from("").is_err());
    }

    #[test]
    fn a_new_session_has_a_kind() {
        assert_eq!(kind_from("acme.chat").unwrap().as_str(), "acme.chat");
        for bad in ["", "none", "Paseo", "(none)"] {
            assert!(kind_from(bad).is_err(), "{bad:?}");
        }
    }
}
