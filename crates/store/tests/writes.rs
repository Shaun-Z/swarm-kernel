//! K-WRITE-COMPARE: what each write of the store rests on, and what holds it.
//!
//! A request reads, decides and then writes. Between the two another process can commit:
//! `principal create`, `rotate` and `revoke`, the commands for passphrases and approvals, and
//! `session accept` all run beside a serving kernel. So a write compares, inside its own
//! transaction, everything that such a command can have changed since the decision.
//!
//! Every write goes through `SqliteStore::write`. That compares the caller's credential and the
//! sessions of its chain (`check_fence`) for all of them, so the table names only what comes on
//! top. A new method that writes fails the test until somebody has asked this question for it.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    /// How a write is safe against what another process committed after the decision.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Held {
        /// It reads what it rests on again in its transaction, and refuses when that differs.
        Compared,
        /// It decides everything inside its transaction.
        Inside,
        /// Nothing that another process can change makes it wrong.
        Free,
    }
    use Held::{Compared, Free, Inside};

    /// Method, what it rests on besides the caller, how that is held.
    const WRITES: &[(&str, &str, Held)] = &[
        // Messages and deliveries.
        (
            "admit",
            "the idempotency key and the limits; a command beside the kernel ends only members that \
             never had a session, and those get no messages",
            Inside,
        ),
        (
            "apply",
            "the state and lease epoch of each delivery; that its recipient has a session when \
             it stays bound (`TransitionWrite::needs_session`); that nobody stranded it before \
             it waits again (`TransitionWrite::revives`); the availability record",
            Compared,
        ),
        (
            "expose",
            "the state of each delivery, and as `apply`",
            Compared,
        ),
        ("write_audit", "that the delivery exists", Compared),
        ("prune", "the age and state of the rows", Inside),
        // Swarms and policies.
        (
            "register_swarm",
            "that the operator lives; the natural key and the Project of the locator",
            Compared,
        ),
        (
            "attach",
            "that the driver lives; the authority, both revisions and its own attachment",
            Compared,
        ),
        ("authority_audit", "that the Swarm exists", Compared),
        (
            "write_availability",
            "the stored record and each deadline",
            Compared,
        ),
        ("node_id", "that there is none yet", Inside),
        // Members, intents and sessions.
        (
            "commit_lifecycle",
            "members: the lineage revision, which every command that ends one raises; \
             policy and placement: their revisions; \
             intents: the state and lease epoch of each, which hold `outcome_unknown` too, \
             because only the kernel changes it; and that the session is current which \
             a new `reset` or `rebind` replaces (`IntentUpsert::needs_session`); a new one \
             waits only for others of the same write; \
             proposals: that each one which it writes is still pending, also when only who \
             asked is added; \
             who asked: the list of the parent is read here, and only the kernel changes a list; \
             sessions: that the one which ends or is followed is current, that the owner of a \
             new one lives, and whether its agent is suspended is read here; \
             credentials: as `issue_credential`; \
             deliveries and availability: as `apply`; \
             spawn history: only the kernel writes it",
            Compared,
        ),
        ("prune_lifecycle", "the age and state of the rows", Inside),
        (
            "accept",
            "the operator, its secret and its Swarm; each session as the human saw it",
            Compared,
        ),
        // Credentials and principals.
        (
            "issue_credential",
            "that the issuer lives and the session is in force; how many there are",
            Compared,
        ),
        (
            "revoke_credentials",
            "nothing: it ends what it finds",
            Inside,
        ),
        (
            "revoke_damaged_credentials",
            "nothing: it ends what it finds",
            Inside,
        ),
        (
            "expire_credential",
            "that it is live and past its time",
            Inside,
        ),
        ("prune_credentials", "the age and state of the rows", Inside),
        ("create_principal", "that its operator lives", Compared),
        ("rotate_principal", "that the principal lives", Inside),
        (
            "rotate_leaked",
            "that the principal lives; what the old token did",
            Inside,
        ),
        (
            "end_leaked",
            "that the principal is revoked; what its token did",
            Inside,
        ),
        (
            "revoke_principal",
            "the settlements, which are planned while the write lock is held (`hold_writes`)",
            Inside,
        ),
        // Passphrases and approvals.
        (
            "set_passphrase",
            "the epoch of the operator; that it has none",
            Compared,
        ),
        (
            "replace_passphrase",
            "the epoch of the operator and its secret",
            Compared,
        ),
        ("book_attempt", "the attempts before it", Inside),
        ("rely_on_secret", "the secret that was verified", Compared),
        (
            "issue_grant",
            "the epoch of the operator and its secret",
            Compared,
        ),
        ("delete_grant", "nothing: it takes an approval away", Free),
        ("withdraw_unused_grant", "that nobody used it", Compared),
        ("purge_grants", "nothing: it takes approvals away", Free),
        ("consume_grant", "that nobody used it", Compared),
        ("operator_audit", "nothing: it says what happened", Free),
        // The extension of Paseo.
        (
            "switch",
            "the authority, the transition and all revisions; each new session as a bind",
            Compared,
        ),
        (
            "consume_handback",
            "that the receipt is open and has this digest",
            Compared,
        ),
        (
            "open_window",
            "that the observer lives, which is not compared: one that was revoked meanwhile \
             cannot log in, and an open window gives it nothing",
            Free,
        ),
        ("close_window", "that the window is open", Compared),
        ("discard_window", "that the window is closed", Compared),
        ("record_shadow", "the state of the window", Compared),
        ("record_observer_gap", "that the window is open", Compared),
        ("prune_shadow", "the age and state of the rows", Inside),
    ];

    /// The functions that may begin a transaction that writes: `write` and what it is made of,
    /// a new or older ledger, and fixtures.
    const BEGINS: &[&str] = &["write_unrecorded", "hold_writes", "migrate"];

    /// The functions of `file` that have a line for which `found` holds, without those that are
    /// only for tests.
    fn functions(file: &str, found: &dyn Fn(&str) -> bool) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let (mut current, mut fixtures) = ("", false);
        for line in file.lines() {
            match line {
                "#[cfg(feature = \"test-fixtures\")]" | "#[cfg(test)]" => fixtures = true,
                "}" => fixtures = false,
                _ => {}
            }
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            let words = code.strip_prefix("pub(crate) ").unwrap_or(code);
            let words = words.strip_prefix("pub ").unwrap_or(words);
            if let Some(name) = words.strip_prefix("fn ") {
                current = name.split(['(', '<']).next().unwrap();
            }
            if !fixtures && found(code) {
                out.insert(current.to_owned());
            }
        }
        out
    }

    fn sources(dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(std::fs::read_to_string(&path).unwrap());
            }
        }
    }

    fn in_the_store(found: &dyn Fn(&str) -> bool) -> BTreeSet<String> {
        let mut files = Vec::new();
        sources(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 10, "{}", files.len());
        (files.iter()).flat_map(|f| functions(f, found)).collect()
    }

    #[test]
    fn every_write_says_what_it_rests_on() {
        let listed: BTreeSet<String> = WRITES.iter().map(|w| w.0.to_owned()).collect();
        assert_eq!(listed.len(), WRITES.len(), "one line for each");
        let calls = |line: &str| line.contains("self.write(") || line.contains("store.write(");
        assert_eq!(in_the_store(&calls), listed);
        for (method, rests_on, held) in WRITES {
            assert!(!rests_on.is_empty(), "{method}: {held:?}");
        }
    }

    /// No method goes around `write`.
    #[test]
    fn only_write_begins_a_transaction_that_writes() {
        let begins = |line: &str| {
            line.contains("TransactionBehavior::")
                || line.contains(".transaction()")
                || line.contains("BEGIN IMMEDIATE")
                || line.contains("BEGIN EXCLUSIVE")
        };
        let listed = BEGINS.iter().map(ToString::to_string).collect();
        assert_eq!(in_the_store(&begins), listed);
    }

    #[test]
    fn a_new_write_is_found() {
        let file = "impl S {\n    pub(crate) fn sneak(&mut self) {\n        self.write(\n    }\n}\n\
             #[cfg(feature = \"test-fixtures\")]\nimpl S {\n    fn seed(&mut self) {\n        \
             self.write(\n    }\n}\nimpl S {\n    // self.write(\n    fn read(&self) {}\n}\n";
        let found = functions(file, &|l| l.contains("self.write("));
        assert_eq!(found, BTreeSet::from(["sneak".to_owned()]));
    }
}
