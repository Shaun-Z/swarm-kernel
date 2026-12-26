//! The member IDs that a Swarm has used (SPEC §14.3): each names the same member for good.
//! They are written with the policy or the lineage row that makes the member, and never
//! deleted. Every write compares with the rows themselves; the table has no index.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, Row, params};
use swarm_kernel_core::asked::{self, AskedBy, Used};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::lineage::LineageMember;
use swarm_kernel_core::traits::{StoreError, UsedId};

use crate::codec::{parse, sql_err, uint};
use crate::schema::{is_member_id, names_in_rows};
use crate::{OpenError, SqliteStore, start};

/// What is stored with `member`. `None`: it has no row, or it has two.
pub(crate) fn of(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<Used>, StoreError> {
    let mut stmt = tx
        .prepare(
            "SELECT asked_by, restored FROM used_members NOT INDEXED
             WHERE swarm_id = ?1 AND member_id = ?2 LIMIT 2",
        )
        .map_err(|e| sql_err(&e))?;
    let rows = stmt.query_map(params![swarm.to_string(), member.as_str()], |r| {
        Ok(read(r, 0))
    });
    let rows: Result<Vec<Used>, _> = rows.map_err(|e| sql_err(&e))?.collect();
    let mut rows = rows.map_err(|e| sql_err(&e))?;
    let one = rows.pop();
    Ok(one.filter(|_| rows.is_empty()))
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

/// Records `member` as used, when it is not yet, with who asked for it.
pub(crate) fn record_in(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
    asked_by: &AskedBy,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO used_members (swarm_id, member_id, asked_by)
         SELECT ?1, ?2, ?3 WHERE NOT EXISTS (SELECT 1 FROM used_members NOT INDEXED
             WHERE swarm_id = ?1 AND member_id = ?2)",
        params![
            swarm.to_string(),
            member.as_str(),
            asked_by.as_ref().map(asked::to_text)
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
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

/// Records the members of the canonical JSON `policy` as used, and adds to the lists of those
/// that it puts below another member.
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
    let mut stmt = tx
        .prepare(
            "SELECT member_id, asked_by, restored FROM used_members NOT INDEXED
             WHERE swarm_id = ?1",
        )
        .map_err(|e| sql_err(&e))?;
    let mut rows = stmt.query([swarm.to_string()]).map_err(|e| sql_err(&e))?;
    while let Some(r) = rows.next().map_err(|e| sql_err(&e))? {
        let id = r.get::<_, String>(0).ok();
        if let Some(id) = id.and_then(|id| id.parse().ok()) {
            used.entry(id)
                .and_modify(|two| *two = Used::default())
                .or_insert(read(r, 1));
        }
    }
    for (member, asked_by) in asked::of_policy(&members, |id| used.get(id).cloned()) {
        if used.contains_key(&member) {
            tx.execute(
                "UPDATE used_members NOT INDEXED SET asked_by = ?3
                 WHERE swarm_id = ?1 AND member_id = ?2",
                params![
                    swarm.to_string(),
                    member.as_str(),
                    asked_by.as_ref().map(asked::to_text)
                ],
            )
            .map_err(|e| sql_err(&e))?;
        } else {
            record_in(tx, swarm, &member, &asked_by)?;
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
    tx.execute(
        "UPDATE used_members NOT INDEXED SET restored =
             coalesce((SELECT value FROM counters WHERE name = 'admission_order'), 0)
         WHERE swarm_id = ?1 AND member_id = ?2 AND restored IS NULL
             AND asked_by IS NOT '[]'",
        params![swarm.to_string(), member.as_str()],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// The tables whose rows name members that have to be used IDs, with their Swarm and name
/// columns.
pub(crate) const NAMING_ROWS: [(&str, &str, [&str; 2]); 3] = [
    ("deliveries", "swarm", ["sender", "recipient"]),
    (
        "proposals",
        "swarm_id",
        ["parent_member_id", "parent_member_id"],
    ),
    (
        "lineage",
        "swarm_id",
        ["parent_member_id", "parent_member_id"],
    ),
];

/// Refuses an upgrade of a ledger with schema `version` to the first one that knows the used
/// IDs, while the name of a sender, a recipient or a parent in an unsettled row cannot be
/// read. The upgrade could not collect that name, so after its repair it would be one that
/// nobody ever had, and that is damage.
pub(crate) fn check_names(c: &Connection, version: u32) -> Result<(), OpenError> {
    for (table, swarm, [one, other]) in NAMING_ROWS {
        let there: bool = c
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
                [table],
                |r| r.get(0),
            )
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        if !there {
            continue;
        }
        let sql = format!(
            "SELECT id, swarm FROM (SELECT rowid AS id, {swarm} AS swarm, {one} AS one,
                    {other} AS other FROM {table} NOT INDEXED WHERE {})
             WHERE NOT ({} AND {}) ORDER BY id LIMIT 1",
            start::unsettled(table),
            is_member_id!("one"),
            is_member_id!("other"),
        );
        let found = c
            .query_row(&sql, [], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1).ok()))
            })
            .optional()
            .map_err(|e| OpenError::from(sql_err(&e)))?;
        if let Some((row, swarm)) = found {
            return Err(OpenError::DamagedName {
                version,
                table,
                row,
                swarm: swarm.and_then(|s| s.parse().ok()),
            });
        }
    }
    Ok(())
}

impl SqliteStore {
    /// Whether `member` is a used ID of `swarm`. SQLite looks for rows that hide one and
    /// returns none of them.
    pub(crate) fn used(&self, swarm: &SwarmId, member: &MemberId) -> Result<UsedId, StoreError> {
        let has = |sql: &str, args: &[&dyn rusqlite::ToSql]| {
            self.conn
                .query_row(&format!("SELECT EXISTS ({sql})"), args, |r| {
                    r.get::<_, bool>(0)
                })
                .map_err(|e| sql_err(&e))
        };
        let (swarm, member) = (swarm.to_string(), member.as_str());
        if has(
            "SELECT 1 FROM used_members NOT INDEXED WHERE swarm_id = ?1 AND member_id = ?2",
            params![swarm, member],
        )? {
            return Ok(UsedId::Yes);
        }
        if has(
            concat!(
                "SELECT 1 FROM used_members NOT INDEXED WHERE swarm_id = ?1 AND NOT ",
                is_member_id!("member_id")
            ),
            params![swarm],
        )? {
            return Ok(UsedId::Unreadable);
        }
        if has(
            "SELECT 1 FROM used_members AS u NOT INDEXED WHERE u.member_id = ?1
               AND NOT EXISTS (SELECT 1 FROM swarms AS w NOT INDEXED
                                 WHERE w.swarm_id = u.swarm_id)",
            params![member],
        )? {
            return Ok(UsedId::WithoutSwarm);
        }
        Ok(UsedId::No)
    }

    /// Records the used IDs that the other rows name and the table lacks, of every Swarm in
    /// which this start found no damage. Nobody can say who asked for them. A name that could not be read at the upgrade comes
    /// in here after its repair.
    pub(crate) fn add_used(&self) -> Result<(), StoreError> {
        self.conn
            .execute(
                concat!(
                    "INSERT INTO used_members (swarm_id, member_id) SELECT * FROM (",
                    names_in_rows!(),
                    " EXCEPT SELECT swarm_id, member_id FROM used_members NOT INDEXED)
                     WHERE swarm_id NOT IN (SELECT value FROM json_each(?1))"
                ),
                [self.marked_at_start()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Removes the launches that an earlier kernel kept for each generation of a member: the
    /// one that its newest `done` `create` or `reset` names stays (SPEC §14.8). Without such an
    /// intent all stay. Not in a Swarm in which this start found damage: an older intent could
    /// speak for one that cannot be read, and the right launch would be gone for good. A start
    /// after the repair does it. This kernel stores one launch for each member, so there is
    /// nothing to remove later.
    pub(crate) fn keep_last_launches(&self) -> Result<(), StoreError> {
        self.conn
            .execute(
                "DELETE FROM member_launch
                 WHERE swarm_id NOT IN (SELECT value FROM json_each(?1))
                   AND (swarm_id, member_id) IN (
                     SELECT swarm_id, member_id FROM member_launch NOT INDEXED
                     GROUP BY swarm_id, member_id HAVING count(*) > 1)
                   AND EXISTS (SELECT 1 FROM (
                       SELECT swarm_id, member_id, coalesce(generation, 0) AS generation, max(seq)
                       FROM intents NOT INDEXED
                       WHERE state = 'done' AND kind IN ('create', 'reset')
                       GROUP BY swarm_id, member_id) AS last
                     WHERE last.swarm_id = member_launch.swarm_id
                       AND last.member_id = member_launch.member_id
                       AND last.generation <> member_launch.generation
                       AND EXISTS (SELECT 1 FROM member_launch AS l NOT INDEXED
                         WHERE l.swarm_id = last.swarm_id AND l.member_id = last.member_id
                           AND l.generation = last.generation))",
                [self.marked_at_start()],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// The Swarms in which this start found damage, as a JSON list.
    fn marked_at_start(&self) -> String {
        let damage = self.damage.borrow();
        let marked = damage.iter().filter_map(|d| match d.whose {
            swarm_kernel_core::traits::Whose::Swarm(s) => Some(format!("\"{s}\"")),
            _ => None,
        });
        format!("[{}]", marked.collect::<Vec<_>>().join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
