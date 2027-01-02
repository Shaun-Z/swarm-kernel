//! `audit list`, `credential list`, `audit show` and `credential show` (SPEC §12.3, §12.9) with
//! the real program, its socket and its ledger.

#![cfg(unix)]

#[cfg(test)]
mod common;

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use rusqlite::Connection;
    use serde_json::{Value, json};

    use super::common::mcp::{Every, Pair, Relay, private};
    use super::common::{BIN, Client, Home, unwritable};

    fn run(home: &Path, args: &[&str]) -> Output {
        let mut c = Command::new(BIN);
        c.arg("--home").arg(home).args(args).output().unwrap()
    }

    /// The output of a command that ends with `status`. No invisible character is in it.
    fn text_of(home: &Path, args: &[&str], status: i32) -> String {
        let out = run(home, args);
        assert_eq!(out.status.code(), Some(status), "{args:?}: {out:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let hidden = |c: char| c != '\n' && (c.is_control() || c == '\u{202e}');
        assert!(!text.contains(hidden), "{args:?}: {text:?}");
        text
    }

    fn json_of(home: &Path, args: &[&str], status: i32) -> Value {
        let text = text_of(home, args, status);
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("{args:?}: {e}: {text}"))
    }

    fn rows<'a>(v: &'a Value, field: &str) -> &'a Vec<Value> {
        v[field].as_array().unwrap_or_else(|| panic!("{v}"))
    }

    fn operator(pair: &Pair) -> PathBuf {
        let file = pair.home.root.join("operator");
        private(&file, pair.secrets[0].as_bytes());
        file
    }

    fn ledger(home: &Path) -> Connection {
        let c = Connection::open(home.join("ledger.sqlite3")).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(20)).unwrap();
        c
    }

    fn write_event(db: &Connection, swarm: Option<&str>, kind: &str, detail: &str) {
        let sql = "INSERT INTO audit (at, swarm, kind, detail, actor)
                   VALUES (5, ?1, ?2, ?3, 'local:cli')";
        db.execute(sql, [swarm, Some(kind), Some(detail)]).unwrap();
    }

    fn files(home: &Path) -> Vec<Option<Vec<u8>>> {
        ["ledger.sqlite3", "ledger.sqlite3-wal"]
            .map(|f| std::fs::read(home.join(f)).ok().filter(|b| !b.is_empty()))
            .to_vec()
    }

    #[test]
    fn the_operator_reads_what_the_ledger_holds() {
        let mut pair = Pair::new();
        let token = operator(&pair);
        let key = token.to_str().unwrap();
        let (bob, _) = pair.token("bob");
        let (_, gone) = pair.token("alice");
        pair.token("alice");
        pair.revoke(&gone);
        let home = pair.home.path.clone();
        let swarm = pair.swarm.clone();
        let online = |words: &[&str]| -> Vec<String> {
            let base = [words[0], "list", "--token-file", key, "--swarm", &swarm];
            (base.iter().chain(&words[1..]))
                .map(|s| (*s).to_owned())
                .collect()
        };
        let get = |words: &[&str], status| {
            let args = online(words);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            json_of(&home, &args, status)
        };

        // The same credentials as in the ledger, and the same words about them.
        let listed = get(&["credential", "--all"], 0);
        assert!(listed["as_of_ms"].is_u64() && listed.get("next_cursor").is_none());
        let all = rows(&listed, "credentials");
        let shown = json_of(
            &home,
            &["credential", "show", "--swarm", &swarm, "--all"],
            0,
        );
        assert_eq!(all, rows(&shown, "credentials"));
        assert!(all.len() >= 3);
        let members: Vec<&str> = (all.iter())
            .map(|c| c["member_id"].as_str().unwrap())
            .collect();
        assert!(members.is_sorted(), "{members:?}");
        for c in all {
            assert_eq!(c["usable"], c["credential_id"] != gone.as_str(), "{c}");
        }
        let live = get(&["credential"], 0);
        assert_eq!(rows(&live, "credentials").len(), all.len() - 1);
        // Who is usable gets in.
        let info = |token: &str| {
            let file = pair.dir().join("credential");
            private(&file, token.as_bytes());
            let args = ["agent", "info", "--credential-file", file.to_str().unwrap()];
            run(&home, &args).status.success()
        };
        assert!(info(&bob));

        // The events, page by page, are those of the Swarm in the ledger.
        {
            let db = ledger(&home);
            write_event(&db, Some(&swarm), "a.test", "red \u{1b}[31m \u{202e} end\n");
            write_event(&db, Some(&swarm), "a.test", &"é".repeat(3_000));
            write_event(&db, None, "a.test", "of nobody");
        }
        let mut found = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut words = vec!["audit", "--limit", "3"];
            if let Some(c) = &cursor {
                words.extend(["--cursor", c]);
            }
            let page = get(&words, 0);
            assert!(rows(&page, "entries").len() <= 3);
            found.extend(rows(&page, "entries").clone());
            match page["next_cursor"].as_str() {
                Some(c) => cursor = Some(c.to_owned()),
                None => break,
            }
        }
        let args = ["audit", "show", "--swarm", &swarm, "--limit", "1000"];
        let stored = json_of(&home, &args, 0);
        let stored = rows(&stored, "entries");
        assert_eq!(found.len(), stored.len());
        for (a, b) in found.iter().zip(stored) {
            assert!(a.get("id").is_none() && b["id"].is_u64() && b["swarm_id"] == swarm.as_str());
            for field in ["at_ms", "kind", "actor", "delivery_id"] {
                assert_eq!(a.get(field), b.get(field));
            }
            if a.get("detail_truncated").is_none() {
                assert_eq!(a["detail"], b["detail"]);
            }
        }
        assert_eq!(found[0]["detail_truncated"], true);
        assert_eq!(found[0]["detail"], "é".repeat(1_024));
        assert_eq!(stored[0]["detail"], "é".repeat(3_000));
        assert_eq!(found[1]["detail"], "red \u{1b}[31m \u{202e} end\n");

        // `audit show` goes on behind an `id`, and has the events of no Swarm.
        let newest = json_of(&home, &["audit", "show", "--limit", "2"], 0);
        let newest = rows(&newest, "entries");
        assert_eq!(newest[0]["detail"], "of nobody");
        assert!(newest[0].get("swarm_id").is_none() && newest[0].get("damaged").is_none());
        let id = newest[0]["id"].to_string();
        let older = json_of(
            &home,
            &["audit", "show", "--limit", "1", "--before", &id],
            0,
        );
        assert_eq!(rows(&older, "entries")[..], newest[1..]);
        let none = json_of(&home, &["audit", "show", "--before", "1"], 0);
        assert_eq!(none, json!({"entries": []}));

        // Nothing tells a token, also not as text for a person.
        for words in [&["audit", "--text"][..], &["credential", "--all", "--text"]] {
            let args = online(words);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let text = text_of(&home, &args, 0);
            assert!(pair.secrets.iter().all(|s| !text.contains(s.as_str())));
        }
        let every = json_of(&home, &["audit", "show", "--limit", "1000"], 0).to_string();
        assert!(pair.secrets.iter().all(|s| !every.contains(s.as_str())));

        // A cursor is for one operator, one Swarm, one limit and one kernel process.
        let first = get(&["audit", "--limit", "1"], 0);
        let cursor = first["next_cursor"].as_str().unwrap().to_owned();
        let refused = |words: &[&str]| {
            let answer = get(words, 2);
            assert_eq!(answer["error"]["code"], "invalid_params", "{words:?}");
        };
        refused(&["audit", "--limit", "2", "--cursor", &cursor]);
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("TERM");
        assert!(kernel.wait().0);
        pair.kernel = Some(pair.home.serve());
        refused(&["audit", "--limit", "1", "--cursor", &cursor]);
        assert_eq!(
            rows(&get(&["audit", "--limit", "1"], 0), "entries").len(),
            1
        );
    }

    #[test]
    fn a_stranger_learns_nothing_and_a_wrong_invocation_reads_nothing() {
        let pair = Pair::new();
        let token = operator(&pair);
        let key = token.to_str().unwrap();
        let home = &pair.home.path;
        let (_, other) = pair.home.principal("operator", None);
        let file = pair.home.root.join("other");
        private(&file, other.as_bytes());
        let other = file.to_str().unwrap();
        let unknown = "swarm_7ZZZZZZZZZZZZZZZZZZZZZZZZZ";
        for command in ["audit", "credential"] {
            let ask = |swarm: &str| {
                let args = [command, "list", "--token-file", other, "--swarm", swarm];
                json_of(home, &args, 3)
            };
            assert_eq!(ask(&pair.swarm), ask(unknown));
            assert_eq!(ask(unknown)["error"]["code"], "not_found");
            for wrong in [
                &[command, "list"][..],
                &[command, "list", "--swarm", &pair.swarm],
                &[command, "list", "--token-file", key],
                &[command, "show", "--token-file", key],
                &[command, "show", "--text"],
            ] {
                let out = run(home, wrong);
                assert_eq!(out.status.code(), Some(2), "{wrong:?}");
                assert!(out.stdout.is_empty() && !out.stderr.is_empty(), "{wrong:?}");
            }
        }
    }

    /// The pages of `credential.list` come together, and those before a failed one are kept.
    #[test]
    fn credential_list_keeps_the_pages_before_a_failure() {
        let mut pair = Pair::new();
        let token = operator(&pair);
        let key = token.to_str().unwrap();
        let (_, gone) = pair.token("bob");
        pair.revoke(&gone);
        // More than a page: as many copies of one that has ended.
        let db = ledger(&pair.home.path);
        let columns: Vec<String> = db
            .prepare("SELECT name FROM pragma_table_info('credentials')")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let values: Vec<&str> = (columns.iter())
            .map(|c| match c.as_str() {
                "credential_id" => "'cred_0123456789ABCDEFGHJKMN' || printf('%03d', n)",
                "token_hash" => "randomblob(32)",
                c => c,
            })
            .collect();
        let sql = format!(
            "WITH RECURSIVE i(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM i WHERE n < 450)
             INSERT INTO credentials ({}) SELECT {} FROM i, credentials WHERE credential_id = ?1",
            columns.join(", "),
            values.join(", ")
        );
        assert_eq!(db.execute(&sql, [&gone]).unwrap(), 450);
        drop(db);
        let args = [
            "credential",
            "list",
            "--token-file",
            key,
            "--swarm",
            &pair.swarm,
            "--all",
        ];
        let whole = json_of(&pair.home.path, &args, 0);
        assert!(rows(&whole, "credentials").len() > 450);

        let (dir, listener) = pair.detour("pages.sock");
        let relay = Relay::start(listener, pair.home.socket());
        relay.every(Some(Every {
            method: "credential.list",
            after: 1,
            carry: false,
            error: json!({"code": "internal", "message": "no"}),
        }));
        let out = run(&dir, &args);
        assert!(!out.status.success());
        let part: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(part["error"]["code"], "internal");
        let part = rows(&part, "credentials");
        assert_eq!(part.len(), 200);
        assert!(part.iter().all(|c| rows(&whole, "credentials").contains(c)));
        // No page at all is no list.
        relay.every(Some(Every {
            method: "credential.list",
            after: 0,
            carry: false,
            error: json!({"code": "not_found", "message": "no"}),
        }));
        let none = json_of(&dir, &args, 3);
        assert!(none.get("credentials").is_none(), "{none}");
    }

    /// Beside damage both lists answer with status 0, and `audit show` reads also a ledger that
    /// no kernel serves. Neither `show` changes a byte.
    #[test]
    fn damage_hides_nothing_and_stays_as_it_is() {
        let mut pair = Pair::new();
        let token = operator(&pair);
        let key = token.to_str().unwrap();
        pair.token("bob");
        pair.token("alice");
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("TERM");
        assert!(kernel.wait().0);
        let home = pair.home.path.clone();
        {
            let db = ledger(&home);
            db.pragma_update(None, "ignore_check_constraints", true)
                .unwrap();
            write_event(&db, Some(&pair.swarm), "S3cret S3cret", "one");
            let sql = "UPDATE credentials SET member = 'S3cret' WHERE rowid = 1";
            assert_eq!(db.execute(sql, []).unwrap(), 1);
        }
        let before = files(&home);
        let shows: [&[&str]; 2] = [&["audit", "show"], &["credential", "show", "--all"]];
        let first = shows.map(|args| json_of(&home, args, 0));
        assert_eq!(first[0]["entries"][0]["damaged"], json!(["kind"]));
        assert!(!first[0].to_string().contains("S3cret"));
        assert!(!first[1].to_string().contains("S3cret"));
        assert!(files(&home) == before, "a byte of the ledger changed");

        pair.kernel = Some(pair.home.serve());
        let swarm = pair.swarm.clone();
        let of = ["--token-file", key, "--swarm", &swarm];
        let status = [&["swarm", "status"][..], &of].concat();
        assert_eq!(json_of(&home, &status, 3)["error"]["code"], "corrupt_store");
        let events = json_of(&home, &[&["audit", "list"][..], &of].concat(), 0);
        let damaged = |e: &Value| e["damaged"] == json!(["kind"]);
        assert!(rows(&events, "entries").iter().any(damaged), "{events}");
        let list = json_of(&home, &[&["credential", "list"][..], &of].concat(), 0);
        let list = rows(&list, "credentials");
        assert!(list.len() >= 2 && list.iter().all(|c| c["usable"] == false));
        // The one that does not say whose it is comes first.
        assert_eq!(list[0]["damaged"], json!(["member_id"]));
        assert!(!format!("{events}{list:?}").contains("S3cret"));

        let kernel = pair.kernel.take().unwrap();
        kernel.signal("TERM");
        kernel.wait();
        ledger(&home)
            .execute_batch(
                "PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;
                 UPDATE principals SET principal_id = 'S3cret' WHERE kind = 'operator'",
            )
            .unwrap();
        let before = files(&home);
        assert!(
            !run(&home, &["principal", "rotate", "--id", &pair.op_id])
                .status
                .success()
        );
        let now = json_of(&home, &["audit", "show", "--limit", "1000"], 0);
        assert!(rows(&now, "entries").iter().any(damaged));
        assert!(files(&home) == before);
    }

    /// An older row of a credential that has ended is put back. No login works with it, and
    /// neither command says that one does (SPEC §15.11).
    #[test]
    fn a_credential_that_the_log_ended_is_not_usable() {
        let mut pair = Pair::new();
        let token = operator(&pair);
        let (secret, id) = pair.token("bob");
        pair.revoke(&id);
        let kernel = pair.kernel.take().unwrap();
        kernel.signal("TERM");
        assert!(kernel.wait().0);
        let home = pair.home.path.clone();
        let back = "UPDATE credentials SET state = 'live', state_at = NULL, end_cause = NULL
                    WHERE credential_id = ?1";
        assert_eq!(ledger(&home).execute(back, [&id]).unwrap(), 1);
        let check = |list: &Value| {
            let of_id = |c: &&Value| c["credential_id"] == id.as_str();
            let c = rows(list, "credentials").iter().find(of_id).unwrap();
            assert_eq!(c["state"], "live", "{c}");
            assert_eq!(c["usable"], false, "{c}");
        };
        check(&json_of(&home, &["credential", "show"], 0));
        pair.kernel = Some(pair.home.serve());
        check(&json_of(&home, &["credential", "show"], 0));
        let key = token.to_str().unwrap();
        let args = [
            "credential",
            "list",
            "--token-file",
            key,
            "--swarm",
            &pair.swarm,
        ];
        check(&json_of(&home, &args, 0));
        let file = pair.dir().join("credential");
        private(&file, secret.as_bytes());
        let args = ["agent", "info", "--credential-file", file.to_str().unwrap()];
        assert_eq!(run(&home, &args).status.code(), Some(6));
    }

    /// SPEC §6: a method that the kernel does not know, before login and after it.
    #[test]
    fn an_unknown_method_has_a_reason() {
        let home = Home::new(None);
        let _kernel = home.serve();
        let (_, token) = home.principal("operator", None);
        let frame = |v: &Value| {
            let b = v.to_string().into_bytes();
            [&u32::try_from(b.len()).unwrap().to_be_bytes()[..], &b].concat()
        };
        let mut before = Client::connect(&home, "operator", &token).unwrap();
        before.stream = Client::raw(&home);
        let mut after = Client::connect(&home, "operator", &token).unwrap();
        for c in [&mut before, &mut after] {
            let ask = json!({"id": 9, "method": "audit.erase", "params": {}});
            c.stream.write_all(&frame(&ask)).unwrap();
            let answer = c.read_frame().unwrap();
            assert_eq!(
                answer,
                json!({"id": 9, "error": {"code": "protocol_error", "message": "unknown method",
                    "data": {"reason": "unknown_method"}}})
            );
            assert_eq!(c.end(), "closed");
        }
    }

    /// A stop that happened and cannot be told is like every other change: status 5.
    #[test]
    fn a_stop_that_nobody_can_read_of_has_status_5() {
        let pair = Pair::new();
        let token = operator(&pair);
        let run = |args: &[&str], out: std::process::Stdio| {
            let mut c = Command::new(BIN);
            c.arg("--home").arg(&pair.home.path).args(args);
            c.args(["--swarm", &pair.swarm, "--token-file"]).arg(&token);
            c.stdout(out).output().unwrap().status.code()
        };
        for way in unwritable() {
            assert_eq!(run(&["swarm", "stop"], way()), Some(5));
            assert_eq!(run(&["swarm", "status"], way()), Some(1));
            assert_eq!(run(&["audit", "list"], way()), Some(1));
        }
    }
}
