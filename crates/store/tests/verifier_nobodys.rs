//! GATE-DAMAGE K (Lead #999, #1002): the rotation or revocation of an operator deletes a
//! passphrase that names no operator only when it can be of nobody else (SPEC §12.4). The store
//! is compared with the rule as this file states it, for every kind of other principal. Without
//! Paseo.

#[cfg(test)]
mod tests {
    use rusqlite::Connection;
    use serde_json::json;
    use swarm_kernel_core::traits::{Actor, PrincipalRef, PrincipalStore as _, WallMs};
    use swarm_kernel_store::{Holder, SqliteStore, points};
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::vectors::authority_harness;

    const A: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const A_DRIVER: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const GONE: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const UNKNOWN: &str = "op_7123456789ABCDEFGHJKMNPQRS";
    const DRV: &str = "drv_1123456789ABCDEFGHJKMNPQRS";
    const OBS: &str = "obs_1123456789ABCDEFGHJKMNPQRS";

    type H = Harness<SqliteStore>;

    fn harness() -> H {
        authority_harness::<SqliteStore>(&json!({
            "principals": {
                "a": {"kind": "operator", "id": A, "scopes": [SWARM]},
                "d": {"kind": "driver", "id": A_DRIVER, "scopes": [SWARM], "operator": A,
                    "capabilities": ["ack"]}},
            "grants": []
        }))
        .unwrap()
    }

    fn raw(h: &H) -> Connection {
        let c = Connection::open(h.service.store().dir().unwrap().join("ledger.sqlite3")).unwrap();
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .unwrap();
        c
    }

    fn texts(c: &Connection, sql: &str) -> Vec<String> {
        let mut s = c.prepare(sql).unwrap();
        s.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// Takes one row out of one index. The row is deleted and written again, while the index
    /// stands for that of a helper table, which gets the entry instead.
    fn lose(h: &H, index: &str, table: &str, row: i64) {
        let db = raw(h);
        let columns = texts(
            &db,
            &format!("SELECT name FROM pragma_table_info('{table}')"),
        );
        let columns = columns.join(", ");
        let n = texts(
            &db,
            &format!("SELECT CAST(seqno AS TEXT) FROM pragma_index_info('{index}')"),
        )
        .len();
        let keys: Vec<String> = (0..n).map(|i| format!("k{i}")).collect();
        let keys = keys.join(", ");
        db.execute_batch(&format!(
            "CREATE TABLE helper ({keys}, UNIQUE ({keys}));
             CREATE TABLE kept AS SELECT rowid AS id, {columns} FROM {table} WHERE rowid = {row};
             DELETE FROM {table} WHERE rowid = {row};"
        ))
        .unwrap();
        let root = |name: &str| -> i64 {
            let sql = "SELECT rootpage FROM sqlite_schema WHERE name = ?1";
            db.query_row(sql, [name], |r| r.get(0)).unwrap()
        };
        let (own, other) = (root(index), root("sqlite_autoindex_helper_1"));
        drop(db);
        let point = |to: i64| {
            let db = raw(h);
            let version: i64 = db
                .query_row("PRAGMA schema_version", [], |r| r.get(0))
                .unwrap();
            db.execute_batch(&format!(
                "PRAGMA writable_schema = ON;
                 UPDATE sqlite_schema SET rootpage = {to} WHERE name = '{index}';
                 PRAGMA schema_version = {}",
                version.wrapping_add(1)
            ))
            .unwrap();
        };
        point(other);
        raw(h)
            .execute_batch(&format!(
                "INSERT INTO {table} (rowid, {columns}) SELECT id, {columns} FROM kept"
            ))
            .unwrap();
        point(own);
        raw(h)
            .execute_batch("DROP TABLE helper; DROP TABLE kept")
            .unwrap();
    }

    /// Another principal than the one that is changed.
    #[derive(Clone, Copy, Debug)]
    struct Other {
        id: &'static str,
        kind: &'static str,
        revoked: i64,
        token: bool,
        /// It has a passphrase under its ID.
        own: bool,
    }

    const LIVE: Other = Other {
        id: B,
        kind: "operator",
        revoked: 0,
        token: true,
        own: false,
    };

    impl Other {
        /// The rule of #1002: whether a passphrase of nobody could be of this one.
        fn could_own(&self) -> bool {
            let readably_revoked = self.revoked == 1 && !self.token;
            let of = |kinds: [&str; 2], id: &str| kinds.contains(&id);
            let powerless =
                of(["driver", "observer"], self.kind) && (self.id == DRV || self.id == OBS);
            let has_its_own = self.own && self.id == B;
            !(readably_revoked || powerless || has_its_own)
        }
    }

    fn others() -> Vec<Other> {
        let mut all = Vec::new();
        for id in [B, DRV, OBS, "", "x y", "op_9", "driver"] {
            for kind in ["operator", "driver", "observer", "", "x"] {
                for (revoked, token) in [
                    (0, true),
                    (1, false),
                    (1, true),
                    (0, false),
                    (7, false),
                    (7, true),
                ] {
                    for own in [false, true] {
                        all.push(Other {
                            id,
                            kind,
                            revoked,
                            token,
                            own,
                        });
                    }
                }
            }
        }
        all
    }

    /// The ledger with these principals and passphrases, and `A` with its own. The last row of
    /// the audit, which nobody can empty.
    fn lay(h: &H, others: &[Other], nobodys: &[&str]) -> i64 {
        let db = raw(h);
        db.execute_batch(&format!(
            "DELETE FROM operator_passphrase;
             DELETE FROM principals WHERE principal_id NOT IN ('{A}', '{A_DRIVER}');
             UPDATE principals SET revoked = 0, epoch = 1, token_hash = randomblob(32);
             INSERT INTO operator_passphrase VALUES ('{A}', 'p', 'r', 1, 1, 1, 0, 0, NULL);
             INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                     revoked, has_passphrase)
                 VALUES ('{GONE}', 'operator', NULL, 2, NULL, 1, 0)"
        ))
        .unwrap();
        for o in others {
            let token = if o.token { "randomblob(32)" } else { "NULL" };
            db.execute(
                &format!(
                    "INSERT INTO principals (principal_id, kind, operator, epoch, token_hash,
                     revoked, has_passphrase)
                     VALUES (?1, ?2, NULL, 1, {token}, ?3, 0)"
                ),
                rusqlite::params![o.id, o.kind, o.revoked],
            )
            .unwrap();
            if o.own {
                phrase(&db, o.id);
            }
        }
        for n in nobodys {
            phrase(&db, n);
        }
        db.execute_batch(
            "UPDATE principals SET has_passphrase = principal_id IN
                 (SELECT principal_id FROM operator_passphrase)
             WHERE kind = 'operator' AND revoked = 0",
        )
        .unwrap();
        let sql = "SELECT coalesce(max(rowid), 0) FROM audit";
        db.query_row(sql, [], |r| r.get(0)).unwrap()
    }

    fn phrase(db: &Connection, of: &str) {
        let sql = "INSERT INTO operator_passphrase VALUES (?1, 'p', 'r', 1, 1, 1, 0, 0, NULL)";
        db.execute(sql, [of]).unwrap();
    }

    fn phrases(h: &H) -> Vec<String> {
        let sql = "SELECT principal_id FROM operator_passphrase NOT INDEXED ORDER BY 1";
        texts(&raw(h), sql)
    }

    #[derive(Clone, Copy, Debug)]
    enum How {
        Rotate,
        Revoke,
    }

    fn change(h: &mut H, how: How, who: &str) -> Result<bool, String> {
        let id = match &who[..3] {
            "op_" => PrincipalRef::Operator(who.parse().unwrap()),
            "drv" => PrincipalRef::Driver(who.parse().unwrap()),
            _ => PrincipalRef::Observer(who.parse().unwrap()),
        };
        let store = h.service.store_mut();
        let r = match how {
            How::Rotate => store
                .rotate_principal(&id, [9; 32], WallMs(5))
                .map(|r| r.is_some()),
            How::Revoke => store
                .revoke_principal(&id, WallMs(5), &[])
                .map(|r| r.is_some()),
        };
        r.map_err(|e| e.to_string())
    }

    fn told(h: &H, since: i64) -> Vec<String> {
        let sql = format!(
            "SELECT detail FROM audit WHERE kind = 'operator.passphrase.nobodys_deleted'
                 AND rowid > {since} ORDER BY 1"
        );
        texts(&raw(h), &sql)
    }

    /// Which passphrases are left when `A` has changed, by the rule.
    fn left(others: &[Other], nobodys: &[&str]) -> Vec<String> {
        let kept = others.iter().any(Other::could_own);
        let mut all: Vec<String> = Vec::new();
        for o in others.iter().filter(|o| o.own) {
            // The one of a revoked operator, or under a name that is no operator, is nobody's.
            let of_somebody = o.id == B && !(o.revoked == 1 && !o.token);
            if of_somebody || kept {
                all.push(o.id.to_owned());
            }
        }
        if kept {
            all.extend(nobodys.iter().map(|n| (*n).to_owned()));
        }
        all.sort();
        all
    }

    #[test]
    fn a_rotation_deletes_a_passphrase_only_when_it_can_be_of_nobody_else() {
        deletes_by_the_rule(How::Rotate);
    }

    #[test]
    fn a_revocation_deletes_a_passphrase_only_when_it_can_be_of_nobody_else() {
        deletes_by_the_rule(How::Revoke);
    }

    fn deletes_by_the_rule(how: How) {
        let mut h = harness();
        let mut wrong = Vec::new();
        let (mut deleted, mut stayed) = (0_usize, 0_usize);
        {
            for o in others() {
                for nobodys in [
                    &[][..],
                    &["x"],
                    &[UNKNOWN],
                    &[A_DRIVER],
                    &[GONE],
                    &["x", UNKNOWN],
                ] {
                    let since = lay(&h, &[o], nobodys);
                    let before = phrases(&h);
                    let done = change(&mut h, how, A);
                    let want = left(&[o], nobodys);
                    let gone = before
                        .len()
                        .checked_sub(want.len().saturating_add(1))
                        .unwrap();
                    if done != Ok(true) || phrases(&h) != want || told(&h, since).len() != gone {
                        wrong.push(format!(
                            "{how:?} {o:?} {nobodys:?}: {done:?} {:?}, not {want:?}; {:?}",
                            phrases(&h),
                            told(&h, since)
                        ));
                    }
                    let count = if gone > 0 { &mut deleted } else { &mut stayed };
                    *count = count.saturating_add(1);
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{}: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(9)]
        );
        assert!(deleted > 300 && stayed > 300, "{deleted} {stayed}");
    }

    /// The terminal rotates or revokes; that a passphrase of nobody goes with it is the kernel's
    /// own doing (SPEC §8 "Audit").
    #[test]
    fn the_deletion_is_the_kernels_and_the_rest_is_the_callers() {
        for (how, kind) in [
            (How::Rotate, "principal.rotated"),
            (How::Revoke, "principal.revoked"),
        ] {
            let mut h = harness();
            let since = lay(&h, &[], &["x"]);
            h.service.store_mut().act_as(Actor::LocalCli);
            assert_eq!(change(&mut h, how, A), Ok(true));
            let sql = format!(
                "SELECT DISTINCT kind || ' ' || actor FROM audit WHERE rowid > {since} ORDER BY 1"
            );
            let want = [
                "operator.passphrase.nobodys_deleted kernel".to_owned(),
                format!("{kind} local:cli"),
            ];
            assert_eq!(texts(&raw(&h), &sql), want, "{how:?}");
        }
    }

    /// Two others: one that could own the row is enough, whatever the other one is.
    #[test]
    fn a_rotation_leaves_it_for_one_principal_that_could_own_it() {
        one_is_enough(How::Rotate);
    }

    #[test]
    fn a_revocation_leaves_it_for_one_principal_that_could_own_it() {
        one_is_enough(How::Revoke);
    }

    fn one_is_enough(how: How) {
        let mut h = harness();
        let free = [
            Other { own: true, ..LIVE },
            Other {
                revoked: 1,
                token: false,
                ..LIVE
            },
            Other {
                id: DRV,
                kind: "driver",
                ..LIVE
            },
        ];
        let blocks: Vec<Other> = others()
            .into_iter()
            .filter(|o| o.could_own() && !o.own && o.id != B && o.id != DRV)
            .collect();
        {
            for f in free {
                let since = lay(&h, &[f], &["x"]);
                assert_eq!(change(&mut h, how, A), Ok(true));
                assert_eq!(phrases(&h), left(&[f], &["x"]), "{f:?}");
                assert_eq!(
                    told(&h, since),
                    [format!(
                        "rowid {} stored principal_id unreadable with {A}",
                        if f.own { 3 } else { 2 }
                    )]
                );
                for b in &blocks {
                    for all in [[f, *b], [*b, f]] {
                        lay(&h, &all, &["x"]);
                        assert_eq!(change(&mut h, how, A), Ok(true));
                        assert_eq!(phrases(&h), left(&all, &["x"]), "{how:?} {all:?}");
                        assert!(phrases(&h).contains(&"x".to_owned()), "{all:?}");
                    }
                }
            }
        }
    }

    /// The change of a driver, an observer, or a principal that is not there or revoked touches
    /// no passphrase.
    #[test]
    fn only_the_change_of_an_operator_deletes_one() {
        let mut h = harness();
        let mut wrong = Vec::new();
        let observer = Other {
            id: OBS,
            kind: "observer",
            ..LIVE
        };
        for how in [How::Rotate, How::Revoke] {
            for who in [A_DRIVER, OBS, UNKNOWN, GONE] {
                let since = lay(&h, &[observer], &["x"]);
                let _ = change(&mut h, how, who);
                assert_eq!(phrases(&h), [A, "x"], "{how:?} {who}");
                assert_eq!(told(&h, since), [""; 0], "{how:?} {who}");
                // Also when the damaged name is the one of a principal that has none.
                lay(&h, &[observer, LIVE], &[who]);
                let _ = change(&mut h, how, who);
                if !phrases(&h).contains(&who.to_owned()) {
                    wrong.push(format!("{how:?} {who}"));
                }
            }
        }
        assert!(wrong.is_empty(), "the passphrase is gone: {wrong:#?}");
    }

    /// An index of either table that lost any row changes no answer.
    #[test]
    fn a_stale_index_changes_no_answer() {
        let worlds: [(&[Other], &[&str]); 5] = [
            (&[LIVE], &["x"]),
            (&[Other { own: true, ..LIVE }], &["x"]),
            (&[Other { id: "x y", ..LIVE }], &[B]),
            (
                &[Other {
                    revoked: 1,
                    token: false,
                    ..LIVE
                }],
                &[B, "x"],
            ),
            (
                &[Other {
                    kind: "driver",
                    ..LIVE
                }],
                &["x"],
            ),
        ];
        let mut met = 0;
        for (others, nobodys) in worlds {
            for how in [How::Rotate, How::Revoke] {
                for table in ["principals", "operator_passphrase"] {
                    let n = {
                        let h = harness();
                        lay(&h, others, nobodys);
                        let sql = format!("SELECT CAST(rowid AS TEXT) FROM {table}");
                        texts(&raw(&h), &sql)
                    };
                    let indexes = {
                        let sql = format!("SELECT name FROM pragma_index_list('{table}')");
                        texts(&raw(&harness()), &sql)
                    };
                    for (index, row) in indexes.iter().flat_map(|i| n.iter().map(move |r| (i, r))) {
                        let mut h = harness();
                        lay(&h, others, nobodys);
                        lose(&h, index, table, row.parse().unwrap());
                        if texts(&raw(&h), "PRAGMA integrity_check") == ["ok"] {
                            continue;
                        }
                        met += 1;
                        let before = phrases(&h);
                        let done = change(&mut h, how, A);
                        let mut want = left(others, nobodys);
                        if done != Ok(true) {
                            want = before;
                        }
                        assert_eq!(
                            phrases(&h),
                            want,
                            "{how:?} {index} {row} {others:?} {done:?}"
                        );
                    }
                }
            }
        }
        assert!(met > 60, "{met}");
    }

    /// The new token, the loss of the old passphrase and the deletion are one change.
    #[test]
    fn a_change_that_fails_deletes_nothing() {
        for how in [How::Rotate, How::Revoke] {
            for point in [
                points::PRINCIPAL,
                points::PRINCIPAL_COMMIT,
                points::REVOKE_AFTER_ATTACHMENTS,
            ] {
                let mut h = harness();
                let since = lay(&h, &[], &["x", UNKNOWN]);
                let state = |h: &H| {
                    let db = raw(h);
                    let mut all = texts(
                        &db,
                        "SELECT principal_id || epoch || revoked || quote(token_hash) FROM principals ORDER BY 1",
                    );
                    all.extend(phrases(h));
                    all.extend(told(h, since));
                    all
                };
                let before = state(&h);
                h.faults.arm(point, 1);
                let done = change(&mut h, how, A);
                if done.is_ok() {
                    // The rotation does not come to the point of the revocation.
                    assert!(
                        matches!(how, How::Rotate) && point == points::REVOKE_AFTER_ATTACHMENTS
                    );
                    continue;
                }
                assert_eq!(state(&h), before, "{how:?} {point}");
                assert_eq!(change(&mut h, how, A), Ok(true));
                assert_eq!(phrases(&h), [""; 0], "{how:?} {point}");
                assert_eq!(told(&h, since).len(), 2);
            }
        }
    }

    /// What the command says afterwards is what the rule found, and whether a kernel starts.
    #[test]
    fn what_is_left_is_named() {
        let mut h = harness();
        for how in [How::Rotate, How::Revoke] {
            for o in others().into_iter().filter(|o| !o.own) {
                lay(&h, &[o], &["x"]);
                assert_eq!(change(&mut h, how, A), Ok(true));
                let left = h.service.store().nobodys_left(&A.parse().unwrap()).unwrap();
                assert_eq!(left.is_some(), o.could_own(), "{o:?}");
                let Some(left) = left else { continue };
                let row = texts(&raw(&h), "SELECT CAST(max(rowid) AS TEXT) FROM principals");
                let named = match left.holders[..] {
                    [Holder::Operator(p)] => p.to_string() == o.id && o.kind == "operator",
                    [Holder::Damaged(p)] => p.to_string() == o.id,
                    [Holder::Unreadable(n)] => n.to_string() == row[0] && !o.id.contains("456789"),
                    _ => false,
                };
                assert!(named, "{o:?}: {:?}", left.holders);
                let starts = h.service.store().dir().map(|d| {
                    SqliteStore::open_beside_damage(d, h.faults.clone(), false)
                        .map(drop)
                        .map_err(|e| e.to_string())
                });
                if let Some(Ok(())) = starts {
                    assert!(!left.refused, "{how:?} {o:?}: a kernel starts");
                }
            }
        }
    }
}
