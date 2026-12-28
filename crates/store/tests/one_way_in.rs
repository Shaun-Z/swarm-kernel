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
    use swarm_kernel_core::traits::{
        ControlStore as _, DamageStore as _, NoFaults, OutboxStore as _, PrincipalRef,
        PrincipalStore as _, Reader, StoreError, WallMs, Whose,
    };
    use swarm_kernel_store::SqliteStore;
    use swarm_kernel_testkit::backend::{DirGuard, temp_store_dir};
    use swarm_kernel_testkit::harness::Harness;
    use swarm_kernel_testkit::vectors::authority_harness;

    const OP: &str = "op_0123456789ABCDEFGHJKMNPQRS";
    const NEW: &str = "op_1123456789ABCDEFGHJKMNPQRS";
    const LATER: &str = "op_2123456789ABCDEFGHJKMNPQRS";
    const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";

    /// The functions of the product that use the connection itself, and why each may.
    const OWN: [(&str, &[&str]); 6] = [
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
    ];
    /// The files whose functions run only when a ledger is opened.
    const AT_OPEN: [&str; 4] = ["start.rs", "logged.rs", "opening.rs", "ext_paseo/start.rs"];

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

    /// The functions that use the field `conn` of the store, by file.
    fn users() -> BTreeMap<String, BTreeSet<String>> {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![];
        sources(&src, &mut files);
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for path in files {
            let name = path.strip_prefix(&src).unwrap();
            let name = name.to_str().unwrap().replace('\\', "/");
            let text = std::fs::read_to_string(&path).unwrap();
            let mut function = "";
            for line in product(&text) {
                if let Some((before, after)) = line.split_once("fn ")
                    && (before.is_empty() || before.ends_with([' ', '(']))
                    && let Some(end) = after.find(['(', '<'])
                {
                    function = &after[..end];
                }
                let code = line.trim_start();
                let uses = ["self.conn", "store.conn", "s.conn"].iter().any(|u| {
                    code.match_indices(u).any(|(at, _)| {
                        let next = code[at + u.len()..].chars().next();
                        !next.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    })
                });
                if uses || code == ".conn" || code.starts_with(".conn.") {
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
        for (file, functions) in &users {
            if AT_OPEN.contains(&file.as_str()) {
                continue;
            }
            for f in functions {
                let ok = allowed.get(file.as_str()).is_some_and(|a| a.contains(&**f));
                assert!(ok, "{file}: `{f}` uses the connection past the guard");
            }
        }
        // No line of the list is out of date.
        for (file, functions) in allowed {
            for f in functions {
                assert!(
                    users[file].contains(f),
                    "{file}: {f} does not use it any more"
                );
            }
        }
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
        let message = json!({"swarm_id": SWARM, "origin_seq": 1,
            "origin_node": "node_0123456789ABCDEFGHJKMNPQRS"});
        let f = json!({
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
        authority_harness::<SqliteStore>(&f).unwrap()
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
