//! DAMAGE-CONTAIN-4A (Lead #2359): the commands that approve something or give a Swarm back
//! refuse what the log says is over, before they ask for a secret and before they write. The
//! real program at a terminal. In each case the sound kernel ends something, and then a table
//! is put back as it was before. No Paseo.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use rusqlite::Connection;
    use serde_json::{Value, json};
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::harness::{Harness, SWARM};
    use swarm_kernel_testkit::session_rows;
    use swarm_kernel_testkit::vectors::authority_harness;

    use super::common::mcp::private;
    use super::common::terminal::{Done, at_terminal};
    use super::common::{Home, rand_suffix, store_its_switch};

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const PASSPHRASE: &str = "a passphrase of the older rows";
    /// All that an offline hand-back writes, except the log and the answer.
    const HANDED_BACK: [&str; 5] = [
        "swarm_authority",
        "paseo_swarms",
        "paseo_handbacks",
        "paseo_handback_items",
        "paseo_handed_back",
    ];

    /// A stopped kernel with one Swarm of a host, and the operator with a passphrase.
    struct World {
        home: Home,
    }

    impl World {
        fn new() -> Self {
            let h: Harness<SqliteStore> = authority_harness(&json!({
                "clock": {"now_utc_ms": 1_700_000_000_000_u64},
                "policy": {"format": 2, "orchestrator_member_id": "lead",
                    "roles": [{"role_id": "orchestrator"}],
                    "members": [{"member_id": "lead", "role_id": "orchestrator", "pool": "p"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "principals": {"operator": {"kind": "operator", "id": OP, "scopes": [SWARM]}}
            }))
            .unwrap();
            let home = Home::new(None);
            let from = h.service.store().dir().unwrap().join("ledger.sqlite3");
            copy(
                &Connection::open(from).unwrap(),
                &home.path.join("ledger.sqlite3"),
            );
            let w = Self { home };
            // The fixture keeps the scopes in memory; a kernel stores them.
            w.sql(&format!(
                "INSERT OR IGNORE INTO grants VALUES ('{OP}', '{SWARM}', 0, 0, '')"
            ));
            store_its_switch(&w.db(), SWARM);
            let set = w.at_terminal(&["operator", "passphrase", "set", "--id", OP]);
            assert!(set.ok, "{}", set.printed);
            w
        }

        fn at_terminal(&self, args: &[&str]) -> Done {
            at_terminal(&self.home, args, PASSPHRASE)
        }

        fn db(&self) -> Connection {
            let c = Connection::open(self.home.path.join("ledger.sqlite3")).unwrap();
            c.pragma_update(None, "foreign_keys", false).unwrap();
            c
        }

        fn sql(&self, sql: &str) {
            self.db().execute_batch(sql).unwrap();
        }

        fn kept(&self) -> PathBuf {
            let to = self.home.root.join(format!("kept-{}", rand_suffix()));
            copy(&self.db(), &to);
            to
        }

        /// `tables` have the rows of `kept` again, and nothing else changes.
        fn put_back(&self, kept: &Path, tables: &[&str]) {
            let db = self.db();
            db.execute("ATTACH ?1 AS old", [kept.to_str().unwrap()])
                .unwrap();
            for t in tables {
                let sql =
                    format!("DELETE FROM main.{t}; INSERT INTO main.{t} SELECT * FROM old.{t}");
                db.execute_batch(&sql).unwrap();
            }
        }

        /// A request as `prepare` writes it, by hand.
        fn request(&self, operation: &str) -> PathBuf {
            let file = self.home.root.join(format!("request-{}", rand_suffix()));
            let body = json!({"format": 1, "operator": OP, "kind": "operation",
                "method": "swarm.downgrade", "params": {"swarm_id": SWARM,
                    "operation_id": operation, "native_mode": "off",
                    "expected_mode_revision": 1, "expected_policy_revision": 1,
                    "expected_lineage_revision": 0, "expected_placement_revision": 0,
                    "expected_driver_epoch": 0}});
            private(&file, body.to_string().as_bytes());
            file
        }

        fn prepare(&self, operation: &str) -> (Done, PathBuf) {
            let out = self.home.root.join(format!("prepared-{}", rand_suffix()));
            let done = self.at_terminal(&[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                SWARM,
                "--native-mode",
                "off",
                "--operation-id",
                operation,
                "--out",
                out.to_str().unwrap(),
            ]);
            (done, out)
        }

        fn downgrade(&self, operation: &str) -> Done {
            self.downgrade_with(&self.request(operation))
        }

        fn downgrade_with(&self, request: &Path) -> Done {
            let receipt = self.home.root.join("receipt");
            let _ = std::fs::remove_file(&receipt);
            let done = self.at_terminal(&[
                "swarm",
                "downgrade",
                "--request",
                request.to_str().unwrap(),
                "--receipt",
                receipt.to_str().unwrap(),
            ]);
            assert_eq!(done.ok, receipt.exists(), "{}", done.printed);
            done
        }

        fn consume(&self, record: &Value, consumer: &str) -> Done {
            let text = |v: &Value| v.as_str().unwrap().to_owned();
            self.at_terminal(&[
                "swarm",
                "receipt",
                "consume",
                "--receipt-id",
                &text(&record["handback"]["header"]["handback_id"]),
                "--swarm",
                SWARM,
                "--operation-id",
                &text(&record["handback"]["header"]["operation_id"]),
                "--digest",
                &text(&record["handback_digest"]),
                "--consumer-operation-id",
                consumer,
            ])
        }

        /// The number of events, the authority and the counts of the passphrase.
        fn state(&self) -> (i64, String, i64) {
            let sql = "SELECT (SELECT count(*) FROM audit),
                (SELECT authority FROM swarm_authority),
                (SELECT coalesce(sum(booked), 0) FROM operator_passphrase)";
            self.db()
                .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
        }

        /// `run` fails, says `why`, asks for no secret and writes nothing.
        fn refuses(&self, why: &str, run: impl FnOnce(&Self) -> Done) {
            let before = self.state();
            let done = run(self);
            assert!(!done.ok, "{}", done.printed);
            assert!(done.printed.contains(why), "{why}: {}", done.printed);
            assert_eq!(done.seen, "", "{why}");
            assert_eq!(self.state(), before, "{why}");
        }

        fn refuses_the_downgrade(&self, why: &str) {
            self.refuses(why, |w| {
                let (done, out) = w.prepare("again");
                assert!(!out.exists());
                done
            });
            self.refuses(why, |w| w.downgrade("again"));
        }
    }

    fn unexplained() -> String {
        format!("swarm {SWARM}: no stored switch explains the authority of this Swarm")
    }

    fn copy(from: &Connection, to: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        from.execute("VACUUM INTO ?1", [to.to_str().unwrap()])
            .unwrap();
        std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn an_older_passphrase_approves_nothing() {
        let w = World::new();
        let old = w.kept();
        let passphrase = |action| ["operator", "passphrase", action, "--id", OP];
        let changed = w.at_terminal(&passphrase("change"));
        assert!(changed.ok, "{}", changed.printed);
        let new = w.kept();
        w.put_back(&old, &["operator_passphrase"]);

        let why = format!("the stored passphrase of {OP} is older than the ledger around it");
        w.refuses_the_downgrade(&why);
        // Whoever knows only the older secrets does not make them good again.
        for action in ["change", "recover", "status"] {
            w.refuses(&why, |w| w.at_terminal(&passphrase(action)));
        }

        w.put_back(&new, &["operator_passphrase"]);
        let done = w.downgrade("again");
        assert!(done.ok, "{}", done.printed);
        assert!(!done.printed.contains("older"), "{}", done.printed);
    }

    /// VTEST DAMAGE-CONTAIN-4A (verifier): the authority is older together with the trace that
    /// the hand-back left. The number beside the authority is the new one, so no number is
    /// higher than another; but the log says to whom the Swarm went at this very number.
    #[test]
    fn verifier_a_swarm_is_not_handed_back_twice_when_its_trace_is_older_too() {
        let mut wrong = Vec::new();
        for tables in [
            &["swarm_authority"][..],
            &["swarm_authority", "paseo_handed_back"],
            // Everything that the hand-back wrote, except the number beside the authority.
            &[
                "swarm_authority",
                "paseo_handbacks",
                "paseo_handback_items",
                "paseo_handed_back",
            ],
        ] {
            let w = World::new();
            let old = w.kept();
            let first = w.downgrade("first");
            assert!(first.ok, "{}", first.printed);
            w.put_back(&old, tables);
            let before = w.state();
            let (prepared, request) = w.prepare("again");
            if !prepared.ok {
                assert!(
                    prepared.printed.contains("corrupt_store"),
                    "{tables:?}: {}",
                    prepared.printed
                );
                assert_eq!(
                    (prepared.seen.as_str(), w.state()),
                    ("", before),
                    "{tables:?}"
                );
                continue;
            }
            let receipt = w.home.root.join("second-receipt");
            let done = w.at_terminal(&[
                "swarm",
                "downgrade",
                "--request",
                request.to_str().unwrap(),
                "--receipt",
                receipt.to_str().unwrap(),
            ]);
            let said = done.printed.contains("older") || prepared.printed.contains("older");
            wrong.push(format!(
                "{tables:?}: prepared; handed back again: {}; a line named it: {said}; {:?} -> {:?}",
                done.ok, before, w.state()
            ));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_swarm_is_not_handed_back_twice() {
        let w = World::new();
        let old = w.kept();
        let first = w.downgrade("first");
        assert!(first.ok, "{}", first.printed);
        let new = w.kept();
        // This one is not older: the host has it.
        let (prepared, _) = w.prepare("again");
        assert!(
            prepared.printed.contains("already_in_mode"),
            "{}",
            prepared.printed
        );

        // Nothing but the log has the hand-back any more.
        w.put_back(&old, &HANDED_BACK);
        let why = format!("swarm {SWARM}: the stored authority with mode_revision 1 is older");
        w.refuses_the_downgrade(&why);

        // Nothing but the number beside the authority has it.
        w.put_back(&new, &HANDED_BACK);
        w.put_back(&old, &HANDED_BACK[..2]);
        w.sql(&session_rows::in_log(
            "DELETE FROM audit WHERE kind = 'swarm.mode.commit';",
        ));
        w.refuses_the_downgrade("corrupt_store");
        // The same, with the number of the hand-back.
        w.put_back(&new, &HANDED_BACK[1..2]);
        w.refuses("corrupt_store", |w| w.prepare("again").0);

        // A copy of the whole ledger agrees with itself. The hand-back is the way out then
        // (EXT-PASEO §15.11 "After a ledger was put back from a copy").
        for file in ["ledger.sqlite3-wal", "ledger.sqlite3-shm"] {
            let _ = std::fs::remove_file(w.home.path.join(file));
        }
        std::fs::copy(&old, w.home.path.join("ledger.sqlite3")).unwrap();
        let (prepared, _) = w.prepare("again");
        assert!(prepared.ok, "{}", prepared.printed);
        let again = w.downgrade("again");
        assert!(again.ok, "{}", again.printed);
    }

    /// Lead #2384: whichever of the tables of a hand-back are older together, with the event in
    /// the log and without it. The two that go on are what nobody can tell from a Swarm that
    /// needs its hand-back: nothing stored says any more that it was handed back.
    #[test]
    fn a_hand_back_is_known_from_whatever_is_left_of_it() {
        const OLDER: [&[&str]; 4] = [
            &["swarm_authority"],
            &["paseo_swarms"],
            &["paseo_handed_back"],
            &["paseo_handbacks", "paseo_handback_items"],
        ];
        let w = World::new();
        let old = w.kept();
        let first = w.downgrade("first");
        assert!(first.ok, "{}", first.printed);
        let new = w.kept();
        let mut goes_on = Vec::new();
        for event in [true, false] {
            if !event {
                w.sql(&session_rows::in_log(
                    "DELETE FROM audit WHERE kind = 'swarm.mode.commit';",
                ));
            }
            for set in 0..1_u32 << OLDER.len() {
                let tables: Vec<&str> = (0..OLDER.len())
                    .filter(|i| set & 1 << i != 0)
                    .flat_map(|i| OLDER[i])
                    .copied()
                    .collect();
                w.put_back(&new, &HANDED_BACK);
                w.put_back(&old, &tables);
                // An authority that is `native` and has its number is the new one.
                let sound = set & 0b11 == 0;
                let (prepared, _) = w.prepare("again");
                assert_eq!(
                    prepared.printed.contains(&unexplained()),
                    !event && set == 0b1101,
                    "{event} {tables:?}: {}",
                    prepared.printed
                );
                if prepared.ok {
                    goes_on.push((event, tables));
                    continue;
                }
                let why = if sound {
                    "already_in_mode"
                } else {
                    "corrupt_store"
                };
                w.refuses(why, |w| w.downgrade("again"));
                assert!(
                    prepared.printed.contains(why),
                    "{event} {tables:?}: {}",
                    prepared.printed
                );
                let named = prepared.printed.contains("(swarm.mode.commit)");
                assert_eq!(named, event && !sound, "{tables:?}: {}", prepared.printed);
            }
        }
        let all_but_the_number = [&HANDED_BACK[..1], &HANDED_BACK[4..], &HANDED_BACK[2..4]];
        let mut expected = vec![(false, all_but_the_number.concat())];
        expected.push((
            false,
            [&HANDED_BACK[..2], &HANDED_BACK[4..], &HANDED_BACK[2..4]].concat(),
        ));
        assert_eq!(goes_on, expected);
    }

    /// Lead #2388: nobody hands a Swarm back without having read that another host may have it,
    /// when no stored switch explains its authority.
    #[test]
    fn an_authority_that_nothing_explains_is_named_before_the_passphrase() {
        let says = |w: &World, operation: &str| {
            let (prepared, request) = w.prepare(operation);
            assert!(prepared.ok, "{}", prepared.printed);
            assert!(
                prepared.printed.contains(&unexplained()),
                "{}",
                prepared.printed
            );
            let done = w.downgrade_with(&request);
            assert!(done.ok, "{}", done.printed);
            assert!(done.before.contains(&unexplained()), "{}", done.printed);
        };
        let w = World::new();
        let old = w.kept();
        let first = w.downgrade("first");
        assert!(first.ok, "{}", first.printed);
        assert!(
            !first.printed.contains("no stored switch"),
            "{}",
            first.printed
        );
        // The number is all that is left of that hand-back.
        w.sql(&session_rows::in_log(
            "DELETE FROM audit WHERE kind = 'swarm.mode.commit';",
        ));
        for table in HANDED_BACK {
            if table != "paseo_swarms" {
                w.put_back(&old, &[table]);
            }
        }
        says(&w, "again");

        // The row of the switch that gave the Swarm to the kernel is lost.
        let w = World::new();
        w.sql("DELETE FROM paseo_swarm_transitions");
        says(&w, "first");
    }

    /// The refusal is right, because nobody can say which of the two is wrong. It names both.
    #[test]
    fn a_switch_that_contradicts_the_authority_is_named() {
        let why = format!("swarm {SWARM}: a stored switch or hand-back contradicts the authority");
        for wrong in [
            "mode_revision = 7",
            "to_authority = 'native', begin_policy_digest = 'x'",
        ] {
            let w = World::new();
            w.sql(&format!("UPDATE paseo_swarm_transitions SET {wrong}"));
            w.refuses_the_downgrade(&why);
        }
        // The line of the log says more, so it stands alone.
        let w = World::new();
        let old = w.kept();
        assert!(w.downgrade("first").ok);
        w.put_back(&old, &["swarm_authority", "paseo_swarms"]);
        let (done, _) = w.prepare("again");
        assert!(!done.ok && !done.printed.contains(&why), "{}", done.printed);
        assert!(done.printed.contains("is older than"), "{}", done.printed);
    }

    /// The hand-back is a way out of other damage, and the human reads of it first.
    #[test]
    fn a_swarm_with_another_older_row_is_handed_back() {
        let w = World::new();
        w.sql(&format!(
            "INSERT INTO audit (at, swarm, kind, detail, actor)
             VALUES (1, '{SWARM}', 'policy.committed', '{SWARM} revision 9 digest x', '{OP}')"
        ));
        let line = format!("swarm {SWARM}: the stored policy revision 1 is older");
        let (prepared, _) = w.prepare("first");
        assert!(prepared.ok, "{}", prepared.printed);
        assert!(prepared.printed.contains(&line), "{}", prepared.printed);
        let done = w.downgrade("first");
        assert!(done.ok, "{}", done.printed);
        assert!(done.printed.contains(&line), "{}", done.printed);
        assert_eq!(w.state().1, "native");
    }

    #[test]
    fn an_operator_that_was_revoked_does_nothing() {
        let w = World::new();
        let old = w.kept();
        let (ok, v) = w.home.cli(&["principal", "revoke", "--id", OP]);
        assert!(ok, "{v}");
        let tables = ["principals", "grants", "operator_passphrase"];
        w.put_back(&old, &tables);
        let why = format!("the stored principal {OP} is older than the ledger around it");
        w.refuses_the_downgrade(&why);

        // Without a passphrase, it gets no new one either, and no driver.
        w.sql("DELETE FROM operator_passphrase; UPDATE principals SET has_passphrase = 0");
        w.refuses_the_downgrade(&why);
        w.refuses(&why, |w| {
            w.at_terminal(&["operator", "passphrase", "set", "--id", OP])
        });
        w.refuses("the store refused the change", |w| {
            w.at_terminal(&["principal", "create", "--kind", "driver", "--operator", OP])
        });
    }

    /// Lead #2379: the next start would refuse the new token.
    #[test]
    fn a_principal_that_was_revoked_gets_no_new_token() {
        let w = World::new();
        let old = w.kept();
        let revoke = ["principal", "revoke", "--id", OP];
        let (ok, v) = w.home.cli(&revoke);
        assert!(ok, "{v}");
        w.put_back(&old, &["principals", "grants", "operator_passphrase"]);
        let file = w.home.root.join("token");
        let rotate = ["principal", "rotate", "--id", OP];
        let to_file = ["--token-file", file.to_str().unwrap()];
        for more in [&[][..], &["--leaked"], &to_file] {
            w.refuses(&format!("principal revoke --id {OP}"), |w| {
                w.at_terminal(&[&rotate[..], more].concat())
            });
        }
        assert!(!file.exists());
        // What the refusal names makes the row agree with the log.
        let (ok, v) = w.home.cli(&revoke);
        assert!(ok, "{v}");
        let done = w.at_terminal(&rotate);
        assert!(!done.ok, "{}", done.printed);
        assert!(!done.printed.contains("corrupt_store"), "{}", done.printed);
    }

    #[test]
    fn a_hand_back_is_not_consumed_twice() {
        let w = World::new();
        let record = w.downgrade("first");
        assert!(record.ok, "{}", record.printed);
        let old = w.kept();
        let done = w.consume(&record.out, "one");
        assert!(done.ok, "{}", done.printed);
        w.put_back(&old, &["paseo_handbacks"]);
        w.refuses("is older than the ledger around it", |w| {
            w.consume(&record.out, "two")
        });
    }

    /// An operation ID is any printable text (SPEC §7.1). Its words are no words of the event:
    /// they neither make a sound Swarm older nor hide a hand-back.
    #[test]
    fn verifier_the_words_of_an_operation_id_say_nothing_about_a_hand_back() {
        let ids = [
            "to",
            "hand it back to Paseo",
            "back to kernel",
            "a mode_revision 900 b",
            "a mode_revision 0 b",
            "undo mode_revision",
            "x to native native_mode off mode_revision 0",
        ];
        let mut wrong = Vec::new();
        for id in ids {
            let w = World::new();
            let old = w.kept();
            let done = w.downgrade(id);
            assert!(done.ok, "{id}: {}", done.printed);
            let (sound, _) = w.prepare("again");
            assert!(!sound.ok, "{id}: {}", sound.printed);
            if !sound.printed.contains("already_in_mode") {
                wrong.push(format!("{id:?}: a sound Swarm counts as older"));
            }
            w.put_back(&old, &HANDED_BACK);
            let (older, _) = w.prepare("again");
            if older.ok || !older.printed.contains("(swarm.mode.commit)") {
                wrong.push(format!("{id:?}: the log does not tell of the hand-back"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// Only a revoked principal gets no new token. For one whose row is merely from before a
    /// rotation, the rotation is the way out that the line names (SPEC §15.11).
    #[test]
    fn verifier_a_principal_that_is_only_older_is_rotated() {
        let w = World::new();
        let old = w.kept();
        let rotate = ["principal", "rotate", "--id", OP];
        let done = w.at_terminal(&rotate);
        assert!(done.ok, "{}", done.printed);
        w.put_back(&old, &["principals"]);
        let line = format!("the stored principal {OP} is older than the ledger around it");
        let (before, _) = w.prepare("again");
        assert!(before.printed.contains(&line), "{}", before.printed);
        let again = w.at_terminal(&rotate);
        assert!(again.ok, "{}", again.printed);
        let (after, _) = w.prepare("again");
        assert!(!after.printed.contains(&line), "{}", after.printed);
    }
}
