//! K-GUARD-2: whatever serves a request reaches the connection through `look`, `read` or `write`
//! of the store, never past them. A read past them would take what a failed call left open for
//! stored rows, and a request would go on in another commit without noticing.

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    use serde_json::json;
    use swarm_kernel_core::delivery::DeliveryState;
    use swarm_kernel_core::traits::{
        AuditEvent, ControlStore as _, DamageStore as _, NoFaults, OutboxStore as _, PrincipalRef,
        PrincipalStore as _, Reader, StoreError, TransitionWrite, WallMs, Whose,
    };
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEW: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const LATER: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
    const OTHER: &str = "swarm_1123456789ABCDEFGHJKMNPQRS";

    /// The functions of the product that use the connection itself, and why each may.
    const OWN: [(&str, &[&str]); 10] = [
        // The guard.
        (
            "one_commit.rs",
            &[
                "look",
                "at_one_commit",
                "end_reads",
                "end_left_over",
                "still_held",
                "run",
            ],
        ),
        // The transactions of writes, which end what is left over before they begin, and the
        // one that such a transaction hands to its write.
        (
            "lib.rs",
            &["write_unrecorded", "hold_writes", "release_writes", "deref"],
        ),
        // A fault that a test plants: it ends the held writes.
        ("lib.rs", &["read"]),
        // Opening a ledger: no request is served yet.
        (
            "lib.rs",
            &[
                "over",
                "checked",
                "unchecked",
                "read_only",
                "configure",
                "migrate",
                "integrity",
            ],
        ),
        // No row is read.
        ("lib.rs", &["set_busy_timeout_ms", "pragmas", "checkpoint"]),
        ("written.rs", &["data_version"]),
        // The checks of a start. No request is served yet.
        (
            "start.rs",
            &[
                "check_keys",
                "check_to_rotate",
                "found_by_index",
                "last_audit_number",
                "owners",
                "passphrases_as_owned",
            ],
        ),
        (
            "logged.rs",
            &[
                "answers_as_logged",
                "deliveries_as_logged",
                "log_is_whole",
                "rows_lost",
            ],
        ),
        ("ext_paseo/start.rs", &["native_from_the_beginning"]),
        // Checks of a start that a request runs too, inside the guard: see `OF_THE_START`.
        ("start.rs", &["broken_values", "each", "values_as_declared"]),
    ];
    /// The files with the checks of a start.
    const START: [&str; 3] = ["start.rs", "logged.rs", "ext_paseo/start.rs"];
    /// Who calls the store's functions in these files from outside. Only `open_rows_of` serves a
    /// request: the hand-back of a Swarm.
    const OF_THE_START: [(&str, &str); 9] = [
        ("ext_paseo/logged.rs", "each"),
        ("ext_paseo/switch.rs", "open_drains"),
        ("lib.rs", "check_to_command"),
        ("lib.rs", "check_to_revoke"),
        ("lib.rs", "check_to_rotate"),
        ("lib.rs", "open_admissions"),
        ("lifecycle.rs", "open_rows_of"),
        // For tests, which compare the ledger before and after.
        ("logged/ends.rs", "each"),
        ("logged/ends.rs", "swarms_that_read"),
    ];
    fn sources(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    fn indent(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }

    /// The lines of `source` without comments and without what only tests compile. The source
    /// is formatted, so an item ends at the next line that is not indented further.
    fn product(source: &str) -> Vec<&str> {
        let mut out = vec![];
        let mut lines = source.lines().peekable();
        while let Some(line) = lines.next() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if code.starts_with("#[cfg(feature = \"test-fixtures\")]") || code == "#[cfg(test)]" {
                let own = indent(line);
                for line in lines.by_ref() {
                    let ends = line.ends_with([';', ',']) || line.trim_start().starts_with('}');
                    if indent(line) == own && ends && !line.trim().is_empty() {
                        break;
                    }
                }
                continue;
            }
            out.push(line);
        }
        out
    }

    /// Whether a line takes the field `conn` of anything: `x.conn`, or a pattern like
    /// `let Self { conn, .. }`. The declaration of a field takes nothing.
    fn uses_conn(code: &str) -> bool {
        code.match_indices("conn").any(|(at, word)| {
            let (before, after) = (&code[..at], &code[at + word.len()..]);
            let ident = |c: char| c.is_alphanumeric() || c == '_';
            if before.ends_with(ident) || after.starts_with(ident) {
                return false;
            }
            let before = before.trim_end();
            let in_braces = before.is_empty() || before.ends_with(['{', ',']);
            let declared = after.starts_with(": Connection") || after.starts_with(": &'a");
            before.ends_with('.')
                || in_braces && after.trim_start().starts_with([',', '}', ':']) && !declared
        })
    }

    #[test]
    fn each_way_to_the_connection_is_seen() {
        for (code, uses) in [
            ("self.conn", true),
            (".conn", true),
            ("this.conn.prepare(sql)", true),
            ("self.0.conn.prepare(sql)", true),
            ("let Self { conn, .. } = self;", true),
            ("let Self { faults, conn: c, .. } = self;", true),
            ("conn,", true),
            ("conn: Connection,", false),
            ("self.connection", false),
            ("look_at_one_commit(&conn)?;", false),
        ] {
            assert_eq!(uses_conn(code), uses, "{code}");
        }
    }

    /// The lines of the product, by file.
    fn files() -> BTreeMap<String, String> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![];
        sources(&src, &mut files);
        let read = |path: std::path::PathBuf| {
            let name = path.strip_prefix(&src).unwrap();
            let name = name.to_str().unwrap().replace('\\', "/");
            (name, std::fs::read_to_string(&path).unwrap())
        };
        files.into_iter().map(read).collect()
    }

    /// The name of the function that begins in `line`.
    fn begins(line: &str) -> Option<&str> {
        let (before, after) = line.split_once("fn ")?;
        let end = after.find(['(', '<'])?;
        (before.is_empty() || before.ends_with([' ', '('])).then_some(&after[..end])
    }

    /// The functions that use the field `conn` of the store, by file.
    fn users() -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, text) in files() {
            let mut function = "";
            for line in product(&text) {
                function = begins(line).unwrap_or(function);
                let code = line.trim_start();
                if uses_conn(code) {
                    let own = out.entry(name.clone()).or_default();
                    own.insert(function.to_owned());
                }
            }
        }
        out
    }

    #[test]
    fn nothing_reads_past_the_guard() {
        let mut allowed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for (file, functions) in OWN {
            allowed.entry(file).or_default().extend(functions);
        }
        let users = users();
        assert!(users["one_commit.rs"].contains("look"), "{users:?}");
        let past: Vec<_> = (users.iter())
            .flat_map(|(file, functions)| functions.iter().map(move |f| (file.as_str(), &**f)))
            .filter(|(file, f)| !allowed.get(file).is_some_and(|a| a.contains(f)))
            .collect();
        assert!(
            past.is_empty(),
            "they use the connection past the guard: {past:?}"
        );
        // What may use it in `read` is the planted fault alone, which reads nothing.
        let files = files();
        let mut function = "";
        let mut in_read = Vec::new();
        for line in product(&files["lib.rs"]) {
            function = begins(line).unwrap_or(function);
            if function == "read" && uses_conn(line.trim_start()) {
                in_read.push(line.trim());
            }
        }
        assert_eq!(
            in_read,
            [r#"let _ = self.conn.execute_batch("ROLLBACK");"#]
        );
        // No line of the list is out of date, and none allows a second function.
        for (file, functions) in allowed {
            for f in functions {
                let lines = product(&files[file]);
                let same = lines.iter().filter(|l| begins(l) == Some(f)).count();
                assert_eq!(same, 1, "{file}: {f}");
                assert!(
                    users[file].contains(f),
                    "{file}: {f} does not use it any more"
                );
            }
        }
    }

    /// The checks of a start read past the guard. A request may use them only through a function
    /// that is known here.
    #[test]
    fn a_request_reaches_the_checks_of_a_start_only_inside_the_guard() {
        let files = files();
        let mut checks = BTreeSet::new();
        for file in START {
            let mut of_the_store = false;
            for line in product(&files[file]) {
                if line.starts_with("impl") {
                    of_the_store = line.contains("SqliteStore");
                }
                if of_the_store && line.trim_start().starts_with("pub") {
                    checks.extend(begins(line));
                }
            }
        }
        let mut callers = BTreeSet::new();
        for (file, text) in &files {
            if START.contains(&file.as_str()) {
                continue;
            }
            for line in product(text) {
                for check in &checks {
                    if line.contains(&format!(".{check}(")) {
                        callers.insert((file.as_str(), *check));
                    }
                    if *check == "open_rows_of" && line.contains(check) {
                        assert!(line.contains("self.at_one_commit(|| self."), "{line}");
                    }
                }
            }
        }
        assert_eq!(callers, OF_THE_START.into());
    }

    fn id(id: &str) -> PrincipalRef {
        PrincipalRef::Operator(id.parse().unwrap())
    }

    fn ledger() -> (DirGuard, SqliteStore) {
        let dir = DirGuard(temp_store_dir().unwrap());
        let mut s = SqliteStore::open(&dir.0, Arc::new(NoFaults)).unwrap();
        s.create_principal(id(OP), None, [1; 32], WallMs(1))
            .unwrap();
        (dir, s)
    }

    /// A Swarm with one session and one message.
    fn swarm() -> Harness<SqliteStore> {
        swarm_and(false)
    }

    /// The same, and with `other` a second Swarm with one message.
    fn swarm_and(other: bool) -> Harness<SqliteStore> {
        let message = json!({"swarm_id": SWARM, "origin_seq": 1,
            "origin_node": "node_0123456789ABCDEFGHJKMNPQRS"});
        let mut f = json!({
            "policy": {"format": 2, "roles": [{"role_id": "r"}],
                "members": [{"member_id": "a", "role_id": "r"}, {"member_id": "b", "role_id": "r"}],
                "concurrency": {"pools": {}, "expiry_minutes": 30}},
            "principals": {"driver": {"kind": "driver", "scopes": [SWARM],
                "id": "drv_0123456789ABCDEFGHJKMNPQRS"}},
            "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                "mode_revision": 1}},
            "sessions": [{"session_id": "sess_0123456789ABCDEFGHJKMNPQRS", "member_id": "a",
                "driver_id": "drv_0123456789ABCDEFGHJKMNPQRS", "epoch": 1}],
            "messages": [{"message_id": message, "from_member_id": "b", "to_member_id": "a", "thread_id": "t", "summary": "s", "body": "b",
                "admitted_at_utc_ms": 1_700_000_000_000_u64}],
            "deliveries": [{"delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                "message_id": message, "state": "queued", "outcome_unknown": false,
                "lease_epoch": 0, "lease_open": false,
                "expires_at_utc_ms": 1_700_001_800_000_u64}]});
        if other {
            f["authority"][OTHER] = f["authority"][SWARM].clone();
            f["principals"]["driver"]["scopes"] = json!([SWARM, OTHER]);
        }
        let mut h = authority_harness::<SqliteStore>(&f).unwrap();
        if other {
            let s = h.service.store_mut();
            let first = "dlv_0123456789ABCDEFGHJKMNPQRS".parse().unwrap();
            let mut d = s.delivery(&first).unwrap().unwrap();
            d.delivery_id = "dlv_1123456789ABCDEFGHJKMNPQRS".parse().unwrap();
            d.message_id.swarm = OTHER.parse().unwrap();
            SqliteStore::seed_message(s, d, WallMs(1_700_000_000_000), b"{}".to_vec()).unwrap();
        }
        h
    }

    /// The number of open sessions is what is stored, not what a failed call left open.
    #[test]
    fn open_sessions_are_counted_without_a_left_over() {
        let mut h = swarm();
        let s = h.service.store_mut();
        let swarm = SWARM.parse().unwrap();
        assert_eq!(s.count_open_sessions(&swarm), Ok(1));
        s.change_silently("BEGIN IMMEDIATE").unwrap();
        assert_eq!(s.change_silently("DELETE FROM sessions"), Ok(1));
        assert_eq!(s.count_open_sessions(&swarm), Ok(1));
        assert_eq!(s.open_sessions(&swarm).unwrap().len(), 1);
    }

    /// SQLite can end the read of a request by itself. The request then reads nothing more: it
    /// would see another commit. After a write, or in the next request, it is a new one.
    #[test]
    fn a_request_whose_read_is_lost_reads_nothing_more() {
        for writes in [false, true] {
            let (dir, mut s) = ledger();
            s.read_together(true);
            assert_eq!(s.principal(&id(NEW)), Ok(None));
            let mut other = SqliteStore::open(&dir.0, Arc::new(NoFaults)).unwrap();
            (other.create_principal(id(NEW), None, [2; 32], WallMs(2))).unwrap();
            assert_eq!(s.principal(&id(NEW)), Ok(None), "another commit");
            s.lose_transaction().unwrap();
            for _ in 0..3 {
                assert_eq!(s.principal(&id(NEW)), Err(StoreError::Unavailable));
                assert_eq!(s.principal(&id(OP)), Err(StoreError::Unavailable));
            }
            if writes {
                (s.create_principal(id(LATER), None, [3; 32], WallMs(3))).unwrap();
            } else {
                s.read_together(false);
                s.read_together(true);
            }
            assert!(s.principal(&id(NEW)).unwrap().is_some(), "{writes}");
        }
    }

    /// A write meets damage, and from any step on nothing works any more, the ROLLBACK included.
    /// Whose the damage is may then be unknown, but it is never said to be everybody's.
    #[test]
    fn damage_that_a_failed_write_met_is_not_everybodys() {
        let mut met = 0;
        for at in 1.. {
            let (_dir, mut s) = ledger();
            let sql = "UPDATE principals SET epoch = -1";
            assert_eq!(s.change_silently(sql), Ok(1));
            let step = Arc::new(AtomicU64::new(0));
            let here = Arc::clone(&step);
            (s.at_each_step(move || here.fetch_add(1, Relaxed) >= at)).unwrap();
            let done = s.rotate_principal(&id(OP), [3; 32], WallMs(3));
            let whole = step.swap(0, Relaxed) <= at;
            assert!(done.is_err(), "{at}: {done:?}");
            let damage = s.take_damage();
            met += u32::from(!damage.is_empty());
            for d in &damage {
                assert_ne!(d.whose, Whose::All, "{at}: {damage:?}");
            }
            if whole {
                assert!(matches!(done, Err(StoreError::Corrupt(_))), "{done:?}");
                assert_eq!(damage.len(), 1);
                break;
            }
        }
        assert!(met > 0);
    }

    /// One write covers two Swarms, and only the row of the second is damaged. Whatever read
    /// fails while the kernel looks whose the damage is, the first one is never held to account.
    #[test]
    fn a_failed_look_never_blames_the_sound_swarm() {
        let mut found = 0;
        for (last, from_then_on) in [(false, false), (false, true), (true, false), (true, true)] {
            for at in 1.. {
                let mut h = swarm_and(true);
                let s = h.service.store_mut();
                let sound = "dlv_0123456789ABCDEFGHJKMNPQRS".parse().unwrap();
                let bad = "dlv_1123456789ABCDEFGHJKMNPQRS".parse().unwrap();
                let write = |s: &SqliteStore, id| {
                    let d = s.delivery(&id).unwrap().unwrap();
                    let mut next = d.status;
                    next.state = DeliveryState::Expired;
                    TransitionWrite {
                        delivery_id: id,
                        expected: d.status,
                        expected_lease: 0,
                        next,
                        close_lease: false,
                        lease: None,
                        deadline: None,
                        domain: None,
                        audit: AuditEvent {
                            kind: "delivery.deadline",
                            detail: String::new(),
                        },
                        also_audit: None,
                        at: WallMs(1_700_000_000_001),
                    }
                };
                let mut writes = [write(s, sound), write(s, bad)];
                if last {
                    writes.reverse();
                }
                let sql = format!("UPDATE deliveries SET state = 'x' WHERE swarm = '{OTHER}'");
                assert_eq!(s.change_silently(&sql), Ok(1));
                assert_eq!(s.take_damage(), BTreeSet::new());
                let step = Arc::new(AtomicU64::new(0));
                let here = Arc::clone(&step);
                s.at_each_step(move || {
                    let n = here.fetch_add(1, Relaxed) + 1;
                    n == at || from_then_on && n > at
                })
                .unwrap();
                let done = s.apply(&writes, &[], None);
                let whole = step.load(Relaxed) < at;
                assert!(done.is_err());
                let met = s.take_damage();
                for d in &met {
                    assert_eq!(
                        d.whose,
                        Whose::Swarm(OTHER.parse().unwrap()),
                        "{at}: {met:?}"
                    );
                }
                found += met.len();
                if whole {
                    assert_eq!(met.len(), 1);
                    break;
                }
            }
        }
        assert!(found > 4, "{found}");
    }

    /// Somebody without the Swarm asks for a damaged delivery. To them it is a missing one, or
    /// nobody can say; that it is there and damaged they never hear, whatever read fails.
    #[test]
    fn a_failed_read_shows_no_damage_to_a_stranger() {
        let delivery = "dlv_0123456789ABCDEFGHJKMNPQRS".parse().unwrap();
        let mut failed = 0;
        let mut h = swarm();
        let s = h.service.store_mut();
        assert_eq!(
            s.change_silently("UPDATE deliveries SET state = 'x'"),
            Ok(1)
        );
        let left = s.stop_at_step().unwrap();
        assert!(matches!(s.delivery(&delivery), Err(StoreError::Corrupt(_))));
        assert_eq!(s.take_damage().len(), 1);
        s.read_as(Some(Reader {
            principal: id(NEW),
            scopes: BTreeSet::new(),
        }));
        for at in 1.. {
            left.store(at, Relaxed);
            let got = s.delivery(&delivery);
            let whole = left.swap(0, Relaxed) > 0;
            let quiet = matches!(got, Ok(None) | Err(StoreError::Unavailable));
            assert!(quiet, "step {at}: {got:?}");
            assert_eq!(s.take_damage(), BTreeSet::new(), "step {at}");
            failed += u32::from(got.is_err());
            if whole {
                assert_eq!(got, Ok(None));
                break;
            }
        }
        assert!(failed > 5, "{failed}");
    }
}
