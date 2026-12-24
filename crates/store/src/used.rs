//! The member IDs that a Swarm has used (SPEC §14.3): each names the same member for good.
//! They are written with the policy or the lineage row that makes the member, and never
//! deleted. Every write compares with the rows themselves; the table has no index.

use rusqlite::{Connection, OptionalExtension, params};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::{StoreError, UsedId};

use crate::codec::sql_err;
use crate::schema::{is_member_id, names_in_rows};
use crate::{OpenError, SqliteStore, start};

/// Records `member` as used.
pub(crate) fn record_in(
    tx: &Connection,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO used_members (swarm_id, member_id)
         SELECT ?1, ?2 EXCEPT
         SELECT swarm_id, member_id FROM used_members NOT INDEXED WHERE swarm_id = ?1",
        params![swarm.to_string(), member.as_str()],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// Records the members of the canonical JSON `policy` as used.
pub(crate) fn record_policy_in(
    tx: &Connection,
    swarm: &SwarmId,
    policy: &[u8],
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO used_members (swarm_id, member_id)
         SELECT ?1, json_extract(m.value, '$.member_id')
         FROM json_each(CAST(?2 AS TEXT), '$.members') AS m EXCEPT
         SELECT swarm_id, member_id FROM used_members NOT INDEXED WHERE swarm_id = ?1",
        params![swarm.to_string(), policy],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// The unsettled rows that name somebody besides the member they are about: the table, its
/// Swarm and name columns, and the states in which nothing happens to a row any more.
pub(crate) fn naming_rows() -> [(&'static str, &'static str, [&'static str; 2], String); 3] {
    [
        (
            "deliveries",
            "swarm",
            ["sender", "recipient"],
            start::terminal_states(),
        ),
        (
            "proposals",
            "swarm_id",
            ["parent_member_id", "parent_member_id"],
            start::decided_states(),
        ),
        (
            "lineage",
            "swarm_id",
            ["parent_member_id", "parent_member_id"],
            "'terminated'".to_owned(),
        ),
    ]
}

/// Refuses an upgrade of a ledger with schema `version` to the first one that knows the used
/// IDs, while the name of a sender, a recipient or a parent in an unsettled row cannot be
/// read. The upgrade could not collect that name, so after its repair it would be one that
/// nobody ever had, and that is damage.
pub(crate) fn check_names(c: &Connection, version: u32) -> Result<(), OpenError> {
    for (table, swarm, [one, other], over) in naming_rows() {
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
                    {other} AS other FROM {table} NOT INDEXED WHERE state NOT IN ({over}))
             WHERE NOT ({} AND {}) ORDER BY id LIMIT 1",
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
               AND NOT EXISTS (SELECT 1 FROM swarms AS w WHERE w.swarm_id = u.swarm_id)",
            params![member],
        )? {
            return Ok(UsedId::WithoutSwarm);
        }
        Ok(UsedId::No)
    }

    /// Records the used IDs that the other rows name and the table lacks, of every Swarm in
    /// which this start found no damage. A name that could not be read at the upgrade comes
    /// in here after its repair.
    pub(crate) fn add_used(&self) -> Result<(), StoreError> {
        let marked = self.damage.borrow();
        let marked = marked.iter().filter_map(|d| match d.whose {
            swarm_kernel_core::traits::Whose::Swarm(s) => Some(format!("\"{s}\"")),
            _ => None,
        });
        let marked = format!("[{}]", marked.collect::<Vec<_>>().join(","));
        self.conn
            .execute(
                concat!(
                    "INSERT INTO used_members SELECT * FROM (",
                    names_in_rows!(),
                    " EXCEPT SELECT swarm_id, member_id FROM used_members NOT INDEXED)
                     WHERE swarm_id NOT IN (SELECT value FROM json_each(?1))"
                ),
                [marked],
            )
            .map_err(|e| sql_err(&e))
            .map(drop)
    }

    /// Records every used ID that the seeded rows name, as the kernel that wrote them would
    /// have. Test fixtures only.
    #[cfg(feature = "test-fixtures")]
    pub fn seed_used(&mut self) -> Result<(), StoreError> {
        self.add_used()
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
