//! The member IDs that a Swarm has used (SPEC §14.3): each names the same member for good.
//! They are written with the policy or the lineage row that makes the member, and never
//! deleted. The table is its own index: the row is found by the member and the Swarm, and no
//! copy of it can differ. Each row also has the epoch of the member's latest session.
//!
//! A search by the key proves only that a row is there. One changed byte in a key can hide
//! other rows from it. So a name counts as free only after a read of the whole table
//! ([`free_among`]).

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, Row, params};
use swarm_kernel_core::asked::{self, AskedBy, Used};
use swarm_kernel_core::ids::{Epoch, MemberId, SwarmId};
use swarm_kernel_core::lineage::LineageMember;
use swarm_kernel_core::traits::{StoreError, UsedId};

use crate::codec::{MAX_NUMBER, corrupt, int, parse, sql_err, uint};

/// What is stored with `member`. `None`: it has no row.
pub(crate) fn of(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<Used>, StoreError> {
    tx.query_row(
        "SELECT asked_by, restored FROM used_members WHERE swarm_id = ?1 AND member_id = ?2",
        params![swarm.to_string(), member.as_str()],
        |r| Ok(read(r, 0)),
    )
    .optional()
    .map_err(|e| sql_err(&e))
}

/// The epoch of the latest session of `member`, 0 when it never had one. `None`: the member has
/// no row. `Some(None)`: the number does not read, which is not the same.
pub(crate) fn last_epoch(
    c: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<Option<u64>>, StoreError> {
    let last: Option<Option<i64>> = c
        .query_row(
            "SELECT last_epoch FROM used_members WHERE swarm_id = ?1 AND member_id = ?2",
            params![swarm.to_string(), member.as_str()],
            |r| Ok(r.get(0).ok()),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let read = |n: Option<i64>| n.and_then(|n| uint(n).ok()).filter(|n| *n <= MAX_NUMBER);
    Ok(last.map(read))
}

/// Notes that `member` has its session with `epoch`.
pub(crate) fn set_last_epoch(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
    epoch: Epoch,
) -> Result<(), StoreError> {
    let changed = tx
        .execute(
            "UPDATE used_members SET last_epoch = ?3
             WHERE swarm_id = ?1 AND member_id = ?2 AND last_epoch < ?3",
            params![swarm.to_string(), member.as_str(), int(epoch.get())?],
        )
        .map_err(|e| sql_err(&e))?;
    if changed == 1 { Ok(()) } else { Err(corrupt()) }
}

/// The columns `asked_by` and `restored`, from the column `at` on. What cannot be read says
/// nothing.
pub(crate) fn read(r: &Row<'_>, at: usize) -> Used {
    let list = r.get::<_, String>(at).ok();
    let order = r.get::<_, i64>(at.saturating_add(1)).ok();
    Used {
        asked_by: list.and_then(|l| asked::from_text(&l)),
        restored: order.and_then(|o| uint(o).ok()),
    }
}

/// Records `member` as used, when it is not yet, with who asked for it. It comes before the row
/// that makes the member, for that row has the ID as well. When nobody can say who
/// asked, a row above the member is damaged, and the member is not taken in: its own row would
/// say nothing that a repair could still find out.
pub(crate) fn record_in(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
    asked_by: &AskedBy,
) -> Result<(), StoreError> {
    let names = params![swarm.to_string(), member.as_str()];
    let known: bool = tx
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM used_members
                 WHERE swarm_id = ?1 AND member_id = ?2)",
            names,
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    if known {
        return Ok(());
    }
    // A lost record is not written again: the new one would say that nothing is lost. Only the
    // other places are asked here, on purpose: whoever gives an ID has asked [`among`] in the
    // same request, and a second read of all records would find nothing else.
    if elsewhere(tx, swarm, member)? != UsedId::No {
        return Err(StoreError::corrupt());
    }
    insert(tx, swarm, member, asked_by)
}

fn insert(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
    asked_by: &AskedBy,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO used_members (swarm_id, member_id, asked_by, last_epoch)
         VALUES (?1, ?2, ?3, 0)",
        params![swarm.to_string(), member.as_str(), to_store(asked_by)?],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// The stored form of a list. A new row never says that nobody can say who asked.
pub(crate) fn to_store(asked_by: &AskedBy) -> Result<String, StoreError> {
    asked_by
        .as_ref()
        .map(asked::to_text)
        .ok_or(StoreError::corrupt())
}

/// Every driver that the ledger has: the list of a member that a fixture brings without saying
/// who asked for it.
#[cfg(feature = "test-fixtures")]
pub(crate) fn every_driver(tx: &Connection) -> Result<AskedBy, StoreError> {
    let list: String = tx
        .query_row(
            "SELECT json_group_array(principal_id) FROM (SELECT principal_id FROM principals
                 WHERE principal_id LIKE 'drv@_%' ESCAPE '@' ORDER BY principal_id)",
            [],
            |r| r.get(0),
        )
        .map_err(|e| sql_err(&e))?;
    Ok(asked::from_text(&list))
}

/// Who asked, when these ask for something below `parent` now.
pub(crate) fn below_in(
    tx: &Connection,
    swarm: &SwarmId,
    parent: &MemberId,
    askers: &AskedBy,
) -> Result<AskedBy, StoreError> {
    Ok(asked::below(askers, of(tx, swarm, parent)?.as_ref()))
}

/// Records the member that `lineage` admits, asked for by `askers` below its parent.
pub(crate) fn record_member_in(
    tx: &Connection,
    m: &LineageMember,
    askers: &AskedBy,
) -> Result<(), StoreError> {
    let asked_by = below_in(tx, &m.swarm, &m.parent, askers)?;
    record_in(tx, &m.swarm, &m.member_id, &asked_by)
}

/// Whether the committed policy of `swarm` names `member`. `None`: nobody can say.
fn in_policy(
    c: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<bool>, StoreError> {
    c.query_row(
        "SELECT CASE WHEN json_valid(CAST(p.policy AS TEXT)) THEN
             EXISTS (SELECT 1 FROM json_tree(CAST(p.policy AS TEXT), '$.members') AS m
                 WHERE m.key = 'member_id' AND m.atom = ?2) END
         FROM policies AS p WHERE p.swarm_id = ?1",
        params![swarm.to_string(), member.as_str()],
        |r| r.get(0),
    )
    .optional()
    .map(|named| named.unwrap_or(Some(false)))
    .map_err(|e| sql_err(&e))
}

/// Records the members of the canonical JSON `policy` as used, and adds to the lists of those
/// that it puts below another member. It comes before `policy` replaces the committed one: a
/// member of that one without a record is refused, for a new record would say that no driver
/// asked for it.
pub(crate) fn record_policy_in(
    tx: &Connection,
    swarm: &SwarmId,
    policy: &[u8],
) -> Result<(), StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT json_extract(m.value, '$.member_id'),
                json_extract(m.value, '$.parent_member_id')
             FROM json_each(CAST(?1 AS TEXT), '$.members') AS m",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt.query_map([policy], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
    });
    let mut members = BTreeMap::new();
    for row in rows.map_err(|e| sql_err(&e))? {
        let (member, parent) = row.map_err(|e| sql_err(&e))?;
        let parent = parent.map(|p| parse(&p)).transpose()?;
        members.insert(parse::<MemberId>(&member)?, parent);
    }
    let mut used: BTreeMap<MemberId, Used> = BTreeMap::new();
    let mut new = Vec::new();
    for id in members.keys().chain(members.values().flatten()) {
        if let Some(row) = of(tx, swarm, id)? {
            used.insert(id.clone(), row);
        } else {
            new.push(id);
        }
    }
    if among(tx, swarm, &new)?.iter().any(|u| *u != UsedId::No) {
        return Err(StoreError::corrupt());
    }
    for (member, asked_by) in asked::of_policy(&members, |id| used.get(id).cloned()) {
        if used.contains_key(&member) {
            tx.execute(
                "UPDATE used_members SET asked_by = ?3
                 WHERE swarm_id = ?1 AND member_id = ?2",
                params![swarm.to_string(), member.as_str(), to_store(&asked_by)?],
            )
            .map_err(|e| sql_err(&e))?;
        } else {
            insert(tx, swarm, &member, &asked_by)?;
        }
    }
    Ok(())
}

/// Notes that an operator starts a new agent for the member ([`Used::restored`]). The first
/// time counts: every later agent is of an operator too.
pub(crate) fn restore_in(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<(), StoreError> {
    // Without the counter nobody knows when that was, and 0 would give the messages of a thief
    // to the operator's agent.
    let now: Option<i64> = tx
        .query_row(
            "SELECT value FROM counters WHERE name = 'admission_order'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| sql_err(&e))?;
    let now = now.filter(|n| *n >= 0).ok_or_else(corrupt)?;
    tx.execute(
        "UPDATE used_members SET restored = ?3
         WHERE swarm_id = ?1 AND member_id = ?2 AND restored IS NULL
             AND asked_by IS NOT '[]'",
        params![swarm.to_string(), member.as_str(), now],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// The tables whose rows name members, with their Swarm and name columns. Each of the names is
/// a used ID (SPEC §14.3): of whoever is or was a member, or has a session, an intent or a
/// message. A parent was a member when its child was admitted or proposed. An ID that was only
/// proposed is not used.
pub(crate) const NAMING_ROWS: [(&str, &str, &[&str]); 8] = [
    ("deliveries", "swarm", &["sender", "recipient"]),
    ("intents", "swarm_id", &["member_id"]),
    ("lanes", "swarm", &["sender", "recipient"]),
    ("lineage", "swarm_id", &["member_id", "parent_member_id"]),
    ("past_sessions", "swarm_id", &["member"]),
    ("proposals", "swarm_id", &["parent_member_id"]),
    ("sessions", "swarm_id", &["member"]),
    ("spawn_history", "swarm_id", &["member_id"]),
];

/// What the records say of each of `members`, after one read of the whole table.
fn free_among(
    c: &Connection,
    swarm: &SwarmId,
    members: &[&MemberId],
) -> Result<Vec<UsedId>, StoreError> {
    let own = swarm.to_string();
    let mut found = vec![UsedId::No; members.len()];
    let mut unreadable = false;
    // `+` keeps SQLite from a search by the key.
    let mut stmt = c
        .prepare("SELECT +member_id, +swarm_id FROM used_members")
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        let text = |at: usize| r.get_ref(at).ok().and_then(|v| v.as_str().ok());
        let (name, of) = (text(0), text(1));
        let is_own = of == Some(&own);
        unreadable |= is_own && !name.is_some_and(|n| MemberId::parse(n).is_ok());
        for (member, used) in members.iter().zip(&mut found) {
            if name != Some(member.as_str()) {
                continue;
            }
            if is_own {
                *used = UsedId::Yes;
            } else if *used == UsedId::No && !registered(c, of)? {
                *used = UsedId::WithoutSwarm;
            }
        }
    }
    if unreadable {
        for used in found.iter_mut().filter(|u| **u != UsedId::Yes) {
            *used = UsedId::Unreadable;
        }
    }
    Ok(found)
}

/// Whether the ledger has the Swarm with this ID.
fn registered(c: &Connection, id: Option<&str>) -> Result<bool, StoreError> {
    c.query_row(
        "SELECT EXISTS (SELECT 1 FROM swarms NOT INDEXED WHERE swarm_id = ?1)",
        [id],
        |r| r.get(0),
    )
    .map_err(|e| sql_err(&e))
}

/// What the other places say of `member`, which has no record of its own: the policy, the
/// lineage, the current and the past sessions.
fn elsewhere(c: &Connection, swarm: &SwarmId, member: &MemberId) -> Result<UsedId, StoreError> {
    let policy = in_policy(c, swarm, member)?;
    if policy == Some(true) {
        return Ok(UsedId::Lost);
    }
    for rows in [
        "SELECT EXISTS (SELECT 1 FROM lineage WHERE swarm_id = ?1 AND member_id = ?2)",
        "SELECT EXISTS (SELECT 1 FROM sessions WHERE swarm_id = ?1 AND member = ?2)",
        "SELECT EXISTS (SELECT 1 FROM past_sessions WHERE swarm_id = ?1 AND member = ?2)",
    ] {
        let of = params![swarm.to_string(), member.as_str()];
        if c.query_row(rows, of, |r| r.get(0))
            .map_err(|e| sql_err(&e))?
        {
            return Ok(UsedId::Lost);
        }
    }
    Ok(policy.map_or(UsedId::Unreadable, |_| UsedId::No))
}

/// Whether each of `members` is a used ID of `swarm`. Everybody asks here, for one source alone
/// can have lost the ID: its record, the policy, the lineage, or a session, current or over.
/// One row is enough, whether it reads or not.
pub(crate) fn among(
    c: &Connection,
    swarm: &SwarmId,
    members: &[&MemberId],
) -> Result<Vec<UsedId>, StoreError> {
    let has = |sql: &str, member: &MemberId| {
        let of = params![swarm.to_string(), member.as_str()];
        c.query_row(sql, of, |r| r.get::<_, bool>(0))
            .map_err(|e| sql_err(&e))
    };
    let mut found = vec![UsedId::Yes; members.len()];
    let mut unknown = Vec::new();
    let record =
        "SELECT EXISTS (SELECT 1 FROM used_members WHERE swarm_id = ?1 AND member_id = ?2)";
    for (member, slot) in members.iter().zip(&mut found) {
        if !has(record, member)? {
            unknown.push((*member, slot));
        }
    }
    if unknown.is_empty() {
        return Ok(found);
    }
    let names: Vec<&MemberId> = unknown.iter().map(|(member, _)| *member).collect();
    let read = free_among(c, swarm, &names)?;
    for ((member, slot), used) in unknown.into_iter().zip(read) {
        *slot = match used {
            // The read of the table finds a record that its key does not find.
            UsedId::Yes => UsedId::Unreadable,
            UsedId::No => elsewhere(c, swarm, member)?,
            other => other,
        };
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::is_member_id;

    /// SQL and `MemberId` agree on what a member ID is.
    #[test]
    fn the_same_names_are_member_ids() {
        let c = Connection::open_in_memory().unwrap();
        let sql = concat!("SELECT ", is_member_id!("?1"));
        let is = |name: &dyn rusqlite::ToSql| -> bool {
            c.query_row(sql, [name], |r| r.get(0)).unwrap()
        };
        let long = "a".repeat(64);
        let mut names: Vec<String> = ["", "a", "kernel-dev", "0", "-a", "_a", "a\0", "a\0b", "é"]
            .map(str::to_owned)
            .to_vec();
        names.extend([long.clone(), long + "a"]);
        for ch in 0_u8..128 {
            names.push(char::from(ch).to_string());
            names.push(format!("a{}", char::from(ch)));
            names.push(format!("a{}b", char::from(ch)));
        }
        for name in names {
            assert_eq!(is(&name), name.parse::<MemberId>().is_ok(), "{name:?}");
        }
        assert!(!is(&7));
        assert!(!is(&b"kid".to_vec()));
        assert!(!is(&rusqlite::types::Null));
    }
}
