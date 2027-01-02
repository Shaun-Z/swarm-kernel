//! The pages of `audit.list`, `audit show` and `credential.list` (SPEC §7.1, §12.3).

use rusqlite::types::ValueRef;
use rusqlite::{Connection, Row, params};
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::shown::{
    BEHIND_CUT, CredentialPage, EventPage, ShownCredential, ShownEvent, ShownStore, cut, is_kind,
    over,
};
use swarm_kernel_core::traits::{Actor, PrincipalRef, StoreError, WallMs};

use crate::codec::{principal, sql_err, uint};
use crate::damage::Of;
use crate::leaked::{SHOWN, lasting, shown, state};
use crate::{SqliteStore, parse_principal};

/// The columns of an event; `?1` is how many bytes of `detail` are wanted.
const EVENT: &str = "a.id, a.at, a.swarm, a.delivery_id, a.kind, a.actor,
    substr(CAST(a.detail AS BLOB), 1, ?1), typeof(a.detail) = 'text',
    length(CAST(a.detail AS BLOB))";

/// The stored text of column `i`, if it is one.
fn text<'r>(r: &'r Row<'_>, i: usize) -> Option<&'r str> {
    match r.get_ref(i) {
        Ok(ValueRef::Text(bytes)) => std::str::from_utf8(bytes).ok(),
        _ => None,
    }
}

fn actor(text: &str) -> Option<Actor> {
    match text {
        "local:cli" => Some(Actor::LocalCli),
        "kernel" => Some(Actor::Kernel),
        id => parse_principal(id).ok().map(Actor::Principal),
    }
}

fn event(r: &Row<'_>, limit: Option<usize>) -> Result<ShownEvent, StoreError> {
    /// A column that can be empty: what it reads as, and whether it is damaged.
    fn optional<T: std::str::FromStr>(r: &Row<'_>, i: usize) -> (Option<T>, bool) {
        let value = text(r, i).and_then(|t| t.parse().ok());
        let damaged = value.is_none() && !matches!(r.get_ref(i), Ok(ValueRef::Null));
        (value, damaged)
    }
    let (swarm, swarm_damaged) = optional(r, 2);
    let (delivery, delivery_damaged) = optional(r, 3);
    let at = r.get::<_, i64>(1).ok().and_then(|v| uint(v).ok());
    let kind = text(r, 4).filter(|k| is_kind(k)).map(str::to_owned);
    let actor = text(r, 5).and_then(actor);
    let is_text = matches!(r.get(7), Ok(true));
    let long = r
        .get::<_, i64>(8)
        .ok()
        .and_then(|n| usize::try_from(n).ok());
    let detail = match r.get_ref(6) {
        Ok(ValueRef::Blob(part)) if is_text => {
            cut(part, limit.unwrap_or(usize::MAX)).map(str::to_owned)
        }
        // SQLite gives no part of a text without bytes.
        Ok(ValueRef::Null) if is_text && long == Some(0) => Some(String::new()),
        _ => None,
    };
    let detail_truncated = detail.is_some() && limit.zip(long).is_some_and(|(l, n)| n > l);
    let damaged = [
        (at.is_none(), "at_ms"),
        (swarm_damaged, "swarm_id"),
        (kind.is_none(), "kind"),
        (actor.is_none(), "actor"),
        (detail.is_none(), "detail"),
        (delivery_damaged, "delivery_id"),
    ];
    Ok(ShownEvent {
        number: r.get(0).map_err(|e| sql_err(&e))?,
        at: at.map(WallMs),
        swarm,
        delivery,
        kind,
        actor,
        detail,
        detail_truncated,
        damaged: (damaged.into_iter().filter(|(bad, _)| *bad))
            .map(|(_, field)| field)
            .collect(),
    })
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The numbers of the credentials of a Swarm behind `first`, in one order, whatever they are
/// stored as: one that ends keeps its number. Both indexes hold it. The time is compared here and
/// not in SQL, where one that cannot be read would leave its row out. Each index is named,
/// because SQLite may choose to read the credentials of every Swarm.
fn numbers(c: &Connection, which: &CredentialPage, first: i64) -> Result<Vec<i64>, StoreError> {
    let mut found = Vec::new();
    let live = "credentials INDEXED BY credentials_live_by_swarm WHERE state = 'live'";
    let dead = "credentials INDEXED BY credentials_dead WHERE state <> 'live'";
    for from in [Some(live), which.all.then_some(dead)]
        .into_iter()
        .flatten()
    {
        let columns = if which.all {
            "rowid"
        } else {
            "rowid, state, state_at, end_cause, issued_at, expires_at"
        };
        let sql = format!("SELECT {columns} FROM {from} AND swarm_id = ?1 AND rowid >= ?2");
        let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
        let mut rows =
            (stmt.query(params![which.swarm.to_string(), first])).map_err(|e| sql_err(&e))?;
        while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
            if which.all || !over(state(r, 1), lasting(r, 4).1, which.now) {
                found.push(r.get(0).map_err(|e| sql_err(&e))?);
            }
        }
    }
    found.sort_unstable();
    // An index that does not fit its table can name a row in both.
    found.dedup();
    Ok(found)
}

impl ShownStore for SqliteStore {
    fn event_page(&self, which: &EventPage) -> Result<Vec<ShownEvent>, StoreError> {
        let last = match which.before {
            None => i64::MAX,
            Some(i64::MIN) => return Ok(Vec::new()),
            Some(before) => before.saturating_sub(1),
        };
        let bytes = which
            .detail
            .map_or(usize::MAX, |n| n.saturating_add(BEHIND_CUT));
        let bytes = count(bytes);
        // The row itself says whose it is, not only the index.
        let sql = if which.swarm.is_some() {
            format!(
                "SELECT {EVENT} FROM audit AS i INDEXED BY audit_by_swarm
                 CROSS JOIN audit AS a NOT INDEXED ON a.id = i.id
                 WHERE i.swarm = ?4 AND i.id <= ?2 AND +a.swarm = ?4
                 ORDER BY i.id DESC LIMIT ?3"
            )
        } else {
            format!(
                "SELECT {EVENT} FROM audit AS a NOT INDEXED
                 WHERE a.id <= ?2 AND ?4 IS NULL ORDER BY a.id DESC LIMIT ?3"
            )
        };
        let found = self.read(Of::Nobody("audit"), |c| {
            let mut stmt = c.prepare(&sql).map_err(|e| sql_err(&e))?;
            let swarm = which.swarm.map(|s| s.to_string());
            let mut rows = (stmt.query(params![bytes, last, count(which.limit), swarm]))
                .map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
                out.push(event(r, which.detail)?);
            }
            Ok(out)
        })?;
        self.count_rows(found.len());
        Ok(found)
    }

    fn credential_page(
        &self,
        which: &CredentialPage,
    ) -> Result<Vec<(i64, ShownCredential)>, StoreError> {
        let first = match which.after {
            None => i64::MIN,
            Some(i64::MAX) => return Ok(Vec::new()),
            Some(after) => after.saturating_add(1),
        };
        self.read(Of::Nobody("credential"), |c| {
            let numbers = numbers(c, which, first)?;
            let sql = format!("{SHOWN} WHERE c.rowid = ?1 AND c.swarm_id = ?2");
            let mut row = c.prepare(&sql).map_err(|e| sql_err(&e))?;
            let mut issuer = c
                .prepare("SELECT EXISTS (SELECT 1 FROM principals WHERE principal_id = ?1)")
                .map_err(|e| sql_err(&e))?;
            let mut out = Vec::new();
            for number in numbers {
                if out.len() >= which.limit {
                    break;
                }
                let mut rows = (row.query(params![number, which.swarm.to_string()]))
                    .map_err(|e| sql_err(&e))?;
                let Some(r) = rows.next().map_err(|e| sql_err(&e))? else {
                    continue;
                };
                let found = shown(r, |p| {
                    let found = issuer.query_row([principal(p)], |r| r.get(0));
                    found.map_err(|e| sql_err(&e))
                })?;
                out.push((number, found));
            }
            Ok(out)
        })
    }

    fn another_operator_has(
        &self,
        swarm: &SwarmId,
        operator: PrincipalRef,
    ) -> Result<bool, StoreError> {
        // CROSS JOIN fixes the order, so the grant is a lookup by its primary key.
        let sql = "SELECT EXISTS (
            SELECT 1 FROM principals AS p CROSS JOIN grants AS g
                ON g.principal = p.principal_id AND g.swarm_id = ?1
            WHERE p.kind = 'operator' AND p.revoked = 0 AND p.principal_id <> ?2)";
        self.read(Of::Nobody("grant"), |c| {
            c.query_row(sql, [swarm.to_string(), principal(&operator)], |r| r.get(0))
                .map_err(|e| sql_err(&e))
        })
    }
}

#[cfg(test)]
mod tests {
    use swarm_kernel_core::traits::PrincipalRef;

    use super::*;

    /// What the code writes as the actor of an event reads as one (SPEC §7.1 `audit.list`).
    #[test]
    fn every_actor_reads_as_it_was_written() {
        let id = "0123456789ABCDEFGHJKMNPQRS";
        let mut all = vec![Actor::LocalCli, Actor::Kernel];
        for kind in ["op", "drv", "obs", "cred"] {
            let who: PrincipalRef = parse_principal(&format!("{kind}_{id}")).unwrap();
            // A new kind of a principal stops here until it is in the list above.
            match who {
                PrincipalRef::Operator(_)
                | PrincipalRef::Driver(_)
                | PrincipalRef::Observer(_)
                | PrincipalRef::Session(_) => all.push(Actor::Principal(who)),
            }
        }
        for who in all {
            match who {
                Actor::LocalCli | Actor::Kernel | Actor::Principal(_) => {}
            }
            assert_eq!(actor(&who.to_string()), Some(who));
        }
        for bad in [
            "",
            "local",
            "kernel ",
            "sess_0123456789ABCDEFGHJKMNPQRS",
            "op_x",
        ] {
            assert_eq!(actor(bad), None, "{bad}");
        }
    }
}
