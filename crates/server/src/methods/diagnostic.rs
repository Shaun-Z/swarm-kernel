//! `audit.list` and `credential.list` (SPEC §7.1): what happened in a Swarm and which credentials
//! it has, also while the Swarm is marked as damaged. No row that they meet marks a Swarm, writes,
//! logs or sends anything ([`Service::diagnostic`]).

use swarm_kernel_core::credential::CredentialState;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::shown::{CredentialPage, EventPage, ShownCredential, ShownEvent};
use swarm_kernel_core::traits::WallMs;
use swarm_kernel_proto::audit::{AuditEntry, AuditListParams, AuditListResult};
use swarm_kernel_proto::credential::{
    CredentialEntry, CredentialListParams, CredentialListResult, EntrySession, MAX_CEILING,
};
use swarm_kernel_proto::text::{Str, Uint53};
use swarm_kernel_proto::wire::GrantWire;

use super::Outcome;
use super::credential::ceiling_grants;
use super::page::{PageBudget, encoded_len};
use crate::caller::Caller;
use crate::cursor;
use crate::service::{Service, Store, invalid, to_object};

/// The entries of one page, with the number of the last one when more follow.
fn fill<T: serde::Serialize, R>(
    budget: &mut PageBudget,
    limit: usize,
    rows: Vec<R>,
    mut entry: impl FnMut(R) -> Result<(i64, T), KernelError>,
) -> Result<(Vec<T>, Option<i64>), KernelError> {
    let mut entries = Vec::new();
    let mut last = None;
    for row in rows {
        if entries.len() == limit {
            return Ok((entries, last));
        }
        let (number, next) = entry(row)?;
        let len = encoded_len(&next)?;
        if !budget.fits_alone(len) {
            return Err(KernelError::Internal);
        }
        if !budget.take(len) {
            return Ok((entries, last));
        }
        entries.push(next);
        last = Some(number);
    }
    Ok((entries, None))
}

fn limit(asked: Option<u16>, default: u16, max: u16) -> Result<usize, KernelError> {
    let limit = asked.unwrap_or(default);
    if (1..=max).contains(&limit) {
        Ok(usize::from(limit))
    } else {
        Err(invalid("limit must be 1-200"))
    }
}

impl<S: Store> Service<S> {
    pub(crate) fn audit_list(&mut self, caller: &Caller, p: AuditListParams) -> Outcome {
        let swarm = p.swarm_id.0;
        let now = self.now();
        let key = self.cursor_key()?;
        let max_frame = self.config.max_frame;
        let result = self.diagnostic(caller, &swarm, |service| {
            let limit = limit(
                p.limit,
                AuditListParams::DEFAULT_LIMIT,
                AuditListParams::MAX_LIMIT,
            )?;
            let tag = cursor::full_tag(
                b"swarm-kernel/audit-list-cursor/1",
                &caller.principal,
                &(p.swarm_id, limit),
            )?;
            let before = (p.cursor.as_ref())
                .map(|c| cursor::unseal(&key, &tag, c))
                .transpose()?;
            let rows = service.store.event_page(&EventPage {
                swarm: Some(swarm),
                before,
                limit: limit.saturating_add(1),
                detail: Some(AuditListParams::DETAIL),
            })?;
            let mut result = AuditListResult {
                as_of_ms: wire_time(now)?,
                entries: Vec::new(),
                next_cursor: Some(cursor::seal(&key, &tag, 0)?),
            };
            let mut budget = PageBudget::new(&result, max_frame)?;
            let (entries, last) = fill(&mut budget, limit, rows, |row| {
                Ok((row.number, audit_entry(row)?))
            })?;
            result.entries = entries;
            result.next_cursor = last.map(|n| cursor::seal(&key, &tag, n)).transpose()?;
            Ok(result)
        })?;
        Ok((to_object(&result)?, Vec::new()))
    }

    pub(crate) fn credential_list(&mut self, caller: &Caller, p: CredentialListParams) -> Outcome {
        let swarm = p.swarm_id.0;
        let now = self.now();
        let key = self.cursor_key()?;
        let max_frame = self.config.max_frame;
        let result = self.diagnostic(caller, &swarm, |service| {
            let limit = limit(
                p.limit,
                CredentialListParams::DEFAULT_LIMIT,
                CredentialListParams::MAX_LIMIT,
            )?;
            let tag = cursor::full_tag(
                b"swarm-kernel/credential-list-cursor/1",
                &caller.principal,
                &(p.swarm_id, p.all, limit),
            )?;
            let after = (p.cursor.as_ref())
                .map(|c| cursor::unseal(&key, &tag, c))
                .transpose()?;
            let rows = service.store.credential_page(&CredentialPage {
                swarm,
                all: p.all,
                now,
                after,
                limit: limit.saturating_add(1),
            })?;
            let mut result = CredentialListResult {
                as_of_ms: wire_time(now)?,
                credentials: Vec::new(),
                next_cursor: Some(cursor::seal(&key, &tag, 0)?),
            };
            let mut budget = PageBudget::new(&result, max_frame)?;
            let (entries, last) = fill(&mut budget, limit, rows, |(number, row)| {
                let mut entry = service.credential_entry(row)?;
                // The longest valid one does not fit the smallest frame.
                let long = |c| encoded_len(c).map(|n| n > CredentialListParams::CEILING);
                if entry.ceiling.as_ref().map(long).transpose()? == Some(true) {
                    entry.ceiling = None;
                    entry.ceiling_omitted = true;
                }
                Ok((number, entry))
            })?;
            result.credentials = entries;
            result.next_cursor = last.map(|n| cursor::seal(&key, &tag, n)).transpose()?;
            Ok(result)
        })?;
        Ok((to_object(&result)?, Vec::new()))
    }

    /// What `credential.list` and `credential show` say of a stored credential. Its `usable` is
    /// that of a kernel that has met the damage which this service has met
    /// ([`Self::mark_damaged`]).
    ///
    /// # Errors
    /// Only when the ledger cannot be read, never for what is in the row.
    pub fn credential_entry(&self, c: ShownCredential) -> Result<CredentialEntry, KernelError> {
        let mut damaged = c.damaged;
        let ceiling = c.ceiling.as_deref().and_then(|stored| {
            let list = (serde_json::from_slice::<Vec<GrantWire>>(stored).ok())
                .filter(|list| list.len() <= MAX_CEILING && ceiling_grants(list).is_ok());
            if list.is_none() {
                damaged.push("ceiling");
            }
            list
        });
        let (ended_at, cause) = match c.state {
            Some(CredentialState::Revoked { at, cause }) => (Some(at), Some(cause.as_str())),
            Some(CredentialState::Expired { at }) => (Some(at), None),
            Some(CredentialState::Live) | None => (None, None),
        };
        let usable = match (c.swarm, c.credential_id) {
            (Some(swarm), Some(id)) if damaged.is_empty() => self.credential_works(&swarm, &id)?,
            _ => false,
        };
        let time = |at: Option<WallMs>| at.map(wire_time).transpose();
        Ok(CredentialEntry {
            credential_id: c.credential_id.map(Str),
            swarm_id: c.swarm.map(Str),
            member_id: c.member.map(Str),
            session: EntrySession {
                session_id: c.session.map(Str),
                epoch: (c.epoch.map(|e| Uint53::try_from(e.get())).transpose())
                    .map_err(|_| KernelError::Internal)?,
            },
            issued_by: c.issued_by.map(|p| p.to_string()),
            issuer_stored: c.issuer_unknown.then_some(false),
            ceiling,
            ceiling_omitted: false,
            issued_at_ms: time(c.issued_at)?,
            expires_at_ms: time(c.expires_at)?,
            state: c.state.map(|s| s.as_str()),
            ended_at_ms: time(ended_at)?,
            cause,
            usable,
            damaged,
        })
    }
}

fn audit_entry(row: ShownEvent) -> Result<AuditEntry, KernelError> {
    Ok(AuditEntry {
        at_ms: row.at.map(wire_time).transpose()?,
        kind: row.kind,
        actor: row.actor.map(|a| a.to_string()),
        detail: row.detail,
        detail_truncated: row.detail_truncated,
        delivery_id: row.delivery.map(Str),
        damaged: row.damaged,
    })
}

fn wire_time(at: WallMs) -> Result<Uint53, KernelError> {
    Uint53::try_from(at.0).map_err(|_| KernelError::Internal)
}

#[cfg(test)]
mod tests {
    use swarm_kernel_proto::text::Cursor;

    use super::*;

    /// A page always has room for one entry: the longest one at the smallest frame.
    #[test]
    fn the_longest_event_fits_the_minimum_frame() {
        let cursor = Cursor::try_from("A".repeat(32)).unwrap();
        let max = Uint53::try_from(swarm_kernel_core::ids::MAX_SAFE_INTEGER).unwrap();
        let around = AuditListResult {
            as_of_ms: max,
            entries: Vec::new(),
            next_cursor: Some(cursor),
        };
        let entry = AuditEntry {
            at_ms: Some(max),
            kind: Some("k".repeat(64)),
            actor: Some("cred_0123456789ABCDEFGHJKMNPQRS".into()),
            // Each byte takes six in JSON.
            detail: Some("\u{1}".repeat(AuditListParams::DETAIL)),
            detail_truncated: true,
            delivery_id: Some(Str("dlv_0123456789ABCDEFGHJKMNPQRS".parse().unwrap())),
            damaged: vec!["at_ms", "kind", "actor", "detail", "delivery_id"],
        };
        let budget = PageBudget::new(&around, 16_384).unwrap();
        assert!(budget.fits_alone(encoded_len(&entry).unwrap()));
    }
}
