//! The schema of the ledger, versioned by `PRAGMA user_version`.
//!
//! Version 24 is the first one of protocol 0.4 and makes all tables at once. A ledger of an
//! older kernel is refused (SPEC §15.13). A later version adds a step to [`STEPS`].
//!
//! The `audit` table is append-only: triggers refuse updates and deletes (SPEC §8:
//! retention never deletes audit events).

use rusqlite::Connection;

/// SQL for whether a row of `deliveries` is **not readably settled**: whatever does not have one
/// of the words of a settled state and the time of its end is open. It never gives NULL. A
/// part of the schema, so it must not change once a kernel is released; a test compares the words with
/// `DeliveryState::is_terminal`. SQLite uses the index `deliveries_open` for a statement that has these
/// words as they are.
macro_rules! not_settled {
    () => {
        "(typeof(state) <> 'text' OR typeof(terminal_at) <> 'integer' \
         OR state NOT IN ('handed_off', 'consumed', 'expired', 'failed'))"
    };
}
pub(crate) use not_settled;

/// The first version of this line of ledgers.
pub const FIRST: u32 = 24;
/// The version this build writes.
pub const VERSION: u32 = 24;

/// Step `i` makes version `FIRST + i` from the one before; the first one from an empty file.
const STEPS: [&[&str]; 1] = [&[CORE, crate::ext_paseo::schema::EXT_SCHEMA]];

/// The SQL of the steps after `version`, each with the version that it makes. 0 is an empty
/// file.
pub(crate) fn steps_after(version: u32) -> impl Iterator<Item = (u32, &'static [&'static str])> {
    (FIRST..).zip(STEPS).filter(move |(v, _)| *v > version)
}

/// Makes the tables of `version` in the empty database `c`.
pub(crate) fn make(c: &Connection, version: u32) -> rusqlite::Result<()> {
    for (_, sql) in steps_after(0).take_while(|(v, _)| *v <= version) {
        for part in sql {
            c.execute_batch(part)?;
        }
    }
    Ok(())
}

/// What a missing value would hide has a stored value of its own: `used`, `state`, 0 or an
/// empty value. A missing value or row is then damage (SPEC §15.11).
///
/// The tables of the kernel itself. Those of the extension follow them.
const CORE: &str = concat!(
    r"
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) STRICT;
INSERT INTO counters (name, value)
    VALUES ('admission_order', 0), ('lease_order', 0), ('suspension', 0);

CREATE TABLE principals (
    principal_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('operator', 'driver', 'observer')),
    operator TEXT REFERENCES principals (principal_id),
    epoch INTEGER NOT NULL,
    token_hash BLOB,
    revoked INTEGER NOT NULL,
    has_passphrase INTEGER NOT NULL CHECK (has_passphrase IN (0, 1)),
    CHECK ((kind = 'operator') = (operator IS NULL)),
    CHECK (has_passphrase = 0 OR kind = 'operator')
) STRICT;
CREATE UNIQUE INDEX principals_by_token ON principals (token_hash)
    WHERE token_hash IS NOT NULL;
CREATE INDEX principals_by_operator ON principals (operator) WHERE operator IS NOT NULL;

CREATE TABLE grants (
    principal TEXT NOT NULL,
    swarm_id TEXT NOT NULL REFERENCES swarms (swarm_id),
    attach_epoch INTEGER NOT NULL CHECK (attach_epoch >= 0),
    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
    kinds TEXT NOT NULL,
    PRIMARY KEY (principal, swarm_id),
    CHECK ((attach_epoch = 0) = (kinds = '')),
    CHECK (attach_epoch > 0 OR worker_generation = 0),
    CHECK (attach_epoch = 0 OR substr(principal, 1, 4) = 'drv_')
) STRICT;

CREATE TABLE operator_passphrase (
    principal_id TEXT PRIMARY KEY REFERENCES principals (principal_id),
    phc TEXT NOT NULL,
    recovery_phc TEXT NOT NULL,
    format INTEGER NOT NULL,
    set_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE operator_attempts (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    failures INTEGER NOT NULL,
    next_attempt_at INTEGER,
    CHECK ((failures > 3) = (next_attempt_at IS NOT NULL))
) STRICT;
INSERT INTO operator_attempts (id, failures) VALUES (1, 0);

CREATE TABLE operator_grants (
    grant_id BLOB PRIMARY KEY,
    principal_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    instance_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    method TEXT NOT NULL,
    swarm_id TEXT,
    operation_id TEXT,
    request_digest BLOB,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL CHECK (used IN (0, 1)),
    consumed_at INTEGER,
    facts_digest BLOB CHECK (facts_digest IS NULL OR length(facts_digest) = 32),
    CHECK ((used = 1) = (consumed_at IS NOT NULL)),
    CHECK ((kind = 'operation') = (facts_digest IS NOT NULL))
) STRICT;
CREATE INDEX operator_grants_open ON operator_grants (principal_id, kind)
    WHERE used = 0;

CREATE TABLE operations (
    principal TEXT NOT NULL,
    method TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    params_digest BLOB NOT NULL,
    result BLOB NOT NULL,
    at INTEGER NOT NULL,
    request_digest BLOB NOT NULL CHECK (length(request_digest) IN (0, 32)),
    auth_method TEXT NOT NULL,
    grant_id TEXT NOT NULL CHECK (grant_id = '' OR auth_method <> 'none'),
    PRIMARY KEY (principal, method, operation_id)
) STRICT;

CREATE TABLE audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    swarm TEXT,
    delivery_id TEXT,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL
) STRICT;
CREATE INDEX audit_by_swarm ON audit (swarm, id) WHERE swarm IS NOT NULL;
CREATE INDEX audit_by_delivery ON audit (delivery_id) WHERE delivery_id IS NOT NULL;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN
    SELECT RAISE(ABORT, 'audit is append-only');
END;

CREATE TABLE swarms (
    swarm_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    locator TEXT NOT NULL,
    team_id TEXT NOT NULL,
    UNIQUE (locator, team_id)
) STRICT;

CREATE TABLE swarm_authority (
    swarm_id TEXT PRIMARY KEY REFERENCES swarms (swarm_id),
    authority TEXT NOT NULL,
    driver_epoch INTEGER NOT NULL,
    worker_generation INTEGER NOT NULL,
    placement_revision INTEGER NOT NULL,
    registered_at INTEGER NOT NULL,
    lineage_revision INTEGER NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('registered', 'created')),
    created_title TEXT NOT NULL,
    created_placement TEXT NOT NULL,
    CHECK (origin = 'created' OR (created_title = '' AND created_placement = '')),
    CHECK (origin = 'registered' OR (placement_revision = 0) = (created_placement = ''))
) STRICT;

CREATE TABLE policies (
    swarm_id TEXT PRIMARY KEY REFERENCES swarms (swarm_id),
    revision INTEGER NOT NULL,
    digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy BLOB NOT NULL,
    committed_at INTEGER NOT NULL,
    committed_by TEXT NOT NULL
) STRICT;

CREATE TABLE used_members (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    asked_by TEXT,
    restored INTEGER CHECK (restored >= 0)
) STRICT;

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    driver TEXT NOT NULL,
    binding BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'ended')),
    ended_at INTEGER,
    end_reason TEXT CHECK (end_reason IS NULL OR end_reason IN ('archived', 'exited',
        'lost', 'detached', 'revoked', 'terminated', 'authority_changed')),
    replaced_at INTEGER,
    suspended INTEGER NOT NULL CHECK (suspended >= 0),
    UNIQUE (swarm_id, member, epoch),
    CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
    CHECK ((state = 'ended') = (end_reason IS NOT NULL))
) STRICT;
CREATE INDEX sessions_open_by_driver ON sessions (driver)
    WHERE state = 'open' AND replaced_at IS NULL;

CREATE TABLE credentials (
    credential_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    session_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 1),
    ceiling BLOB NOT NULL,
    issued_by TEXT NOT NULL,
    issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    state TEXT NOT NULL CHECK (state IN ('live', 'revoked', 'expired')),
    state_at INTEGER CHECK (state_at IS NULL OR state_at >= 0),
    end_cause TEXT CHECK (end_cause IS NULL OR end_cause IN ('revoked', 'authority_left',
        'issuer_revoked', 'member_ended', 'session_ended')),
    CHECK ((state = 'live') = (state_at IS NULL)),
    CHECK ((state = 'revoked') = (end_cause IS NOT NULL))
) STRICT;
CREATE INDEX credentials_live_by_session ON credentials (session_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_swarm ON credentials (swarm_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_issuer ON credentials (issued_by) WHERE state = 'live';
CREATE INDEX credentials_live_expiry ON credentials (expires_at) WHERE state = 'live';
CREATE INDEX credentials_dead ON credentials (swarm_id, state_at) WHERE state <> 'live';

CREATE TABLE availability (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    state TEXT NOT NULL,
    reason TEXT NOT NULL,
    report_id TEXT,
    report_digest BLOB,
    since INTEGER NOT NULL,
    reported_at INTEGER NOT NULL,
    retry_after INTEGER,
    wait_end INTEGER,
    probe TEXT,
    PRIMARY KEY (swarm_id, member_id)
) STRICT;
CREATE INDEX availability_waiting ON availability (wait_end)
    WHERE wait_end IS NOT NULL;

CREATE TABLE lanes (
    swarm TEXT NOT NULL,
    recipient TEXT NOT NULL,
    sender TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (swarm, recipient, sender)
) STRICT;

CREATE TABLE seqs (
    swarm TEXT NOT NULL,
    node TEXT NOT NULL,
    last INTEGER NOT NULL,
    PRIMARY KEY (swarm, node)
) STRICT;

CREATE TABLE messages (
    swarm TEXT NOT NULL,
    node TEXT NOT NULL,
    seq INTEGER NOT NULL,
    delivery_id TEXT NOT NULL UNIQUE,
    admitted_at INTEGER NOT NULL,
    content BLOB NOT NULL,
    PRIMARY KEY (swarm, node, seq)
) STRICT;

CREATE TABLE deliveries (
    delivery_id TEXT PRIMARY KEY,
    swarm TEXT NOT NULL,
    node TEXT NOT NULL,
    seq INTEGER NOT NULL,
    sender TEXT NOT NULL,
    recipient TEXT NOT NULL,
    state TEXT NOT NULL,
    outcome_unknown INTEGER NOT NULL,
    lease_epoch INTEGER NOT NULL,
    lease_open INTEGER NOT NULL,
    holder TEXT,
    holder_idempotent INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    admission_order INTEGER NOT NULL UNIQUE,
    terminal_at INTEGER,
    holder_driver_epoch INTEGER,
    held_remaining INTEGER,
    hard_end INTEGER,
    holder_attach_epoch INTEGER,
    domain_driver TEXT,
    domain_kind TEXT,
    domain_handle TEXT,
    stranded INTEGER NOT NULL DEFAULT 0 CHECK (stranded IN (0, 1)),
    lease_session_id TEXT,
    lease_session_epoch INTEGER,
    exposed INTEGER NOT NULL DEFAULT 0 CHECK (exposed IN (0, 1)),
    withdrawn INTEGER NOT NULL DEFAULT 0 CHECK (withdrawn IN (0, 1)),
    hold TEXT NOT NULL DEFAULT 'never',
    UNIQUE (swarm, node, seq),
    CHECK ((holder_driver_epoch IS NULL) = (holder_attach_epoch IS NULL)
        AND (holder IS NOT NULL OR holder_driver_epoch IS NULL)),
    CHECK (lease_open = 0 OR (holder IS NOT NULL AND domain_driver IS NOT NULL)),
    CHECK (CASE hold
        WHEN 'never' THEN hard_end IS NULL AND held_remaining IS NULL
        WHEN 'held' THEN hard_end IS NOT NULL AND held_remaining IS NOT NULL
        WHEN 'released' THEN hard_end IS NOT NULL AND held_remaining IS NULL
        ELSE 0 END),
    FOREIGN KEY (swarm, node, seq) REFERENCES messages (swarm, node, seq)
) STRICT;
CREATE INDEX deliveries_by_state ON deliveries (swarm, state, admission_order);
CREATE INDEX deliveries_due ON deliveries (expires_at)
    WHERE state IN ('queued', 'dispatching');
CREATE INDEX deliveries_terminal ON deliveries (terminal_at)
    WHERE terminal_at IS NOT NULL;
CREATE INDEX deliveries_inbox ON deliveries (swarm, recipient, admission_order)
    WHERE state IN ('queued', 'dispatching', 'handed_off', 'uncertain');
CREATE INDEX deliveries_open ON deliveries (swarm, admission_order) WHERE ",
    not_settled!(),
    r";

CREATE TABLE idempotency (
    swarm TEXT NOT NULL,
    sender TEXT NOT NULL,
    key TEXT NOT NULL,
    fingerprint BLOB NOT NULL,
    node TEXT NOT NULL,
    seq INTEGER NOT NULL,
    delivery_id TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    PRIMARY KEY (swarm, sender, key)
) STRICT;

CREATE TABLE lineage (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    parent_member_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    grants BLOB NOT NULL,
    depth INTEGER NOT NULL,
    state TEXT NOT NULL,
    origin_node TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    activated_at INTEGER,
    activated_epoch INTEGER,
    terminated_at INTEGER,
    terminated_reason TEXT,
    terminated_by TEXT,
    counted INTEGER NOT NULL CHECK (counted IN (0, 1)),
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
CREATE INDEX lineage_live ON lineage (swarm_id, member_id, generation)
    WHERE state != 'terminated';

CREATE TABLE member_launch (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    launch_digest BLOB NOT NULL,
    prompt_digest BLOB NOT NULL,
    binding_kind TEXT NOT NULL,
    PRIMARY KEY (swarm_id, member_id)
) STRICT;

CREATE TABLE spawn_history (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    at INTEGER NOT NULL
) STRICT;
CREATE INDEX spawn_history_at ON spawn_history (swarm_id, at);

CREATE TABLE proposals (
    proposal_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    parent_member_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    grants BLOB NOT NULL,
    depth INTEGER NOT NULL,
    request_digest BLOB NOT NULL,
    launch_digest BLOB NOT NULL,
    prompt_digest BLOB NOT NULL,
    replay_key TEXT NOT NULL,
    reasons TEXT NOT NULL,
    proposal_digest BLOB NOT NULL,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    decided_at INTEGER,
    decided_by TEXT,
    decision_auth TEXT,
    decision_grant TEXT,
    asked_by TEXT
) STRICT;
CREATE INDEX proposals_swarm ON proposals (swarm_id, created_at);
CREATE INDEX proposals_pending ON proposals (swarm_id, created_at, proposal_id)
    WHERE state = 'pending';

CREATE TABLE intents (
    intent_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    member_id TEXT,
    generation INTEGER,
    origin TEXT NOT NULL,
    expected_session TEXT,
    expected_epoch INTEGER,
    binding BLOB,
    launch_digest BLOB,
    prompt_digest BLOB,
    depends_on TEXT NOT NULL,
    replay_key TEXT NOT NULL,
    state TEXT NOT NULL,
    lease_epoch INTEGER NOT NULL,
    outcome_unknown INTEGER NOT NULL,
    lease_driver_epoch INTEGER,
    lease_idempotent INTEGER,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    settled_at INTEGER,
    reason TEXT,
    exempt INTEGER NOT NULL,
    binding_kind TEXT NOT NULL,
    lease_driver TEXT,
    lease_attach_epoch INTEGER,
    pin_driver TEXT,
    pin_kind TEXT,
    placement TEXT NOT NULL,
    has_part INTEGER NOT NULL CHECK (has_part IN (0, 1)),
    CHECK (has_part = 0 OR placement = ''),
    CHECK ((lease_driver_epoch IS NULL) = (lease_driver IS NULL)
        AND (lease_driver_epoch IS NULL) = (lease_idempotent IS NULL)
        AND (lease_driver_epoch IS NULL) = (lease_attach_epoch IS NULL)),
    CHECK ((pin_driver IS NULL) = (pin_kind IS NULL)),
    CHECK (pin_driver IS NOT NULL OR (outcome_unknown = 0 AND kind <> 'cleanup')),
    CHECK ((expected_session IS NULL) = (expected_epoch IS NULL)),
    CHECK (expected_session IS NOT NULL OR kind NOT IN ('archive', 'reset', 'rebind'))
) STRICT;
CREATE UNIQUE INDEX intents_seq ON intents (swarm_id, seq);
CREATE INDEX intents_open ON intents (swarm_id, seq)
    WHERE state NOT IN ('done', 'failed', 'cancelled');
CREATE INDEX intents_by_state ON intents (swarm_id, state, seq);
CREATE INDEX intents_by_member ON intents (swarm_id, member_id, seq);
CREATE INDEX intents_by_member_state ON intents (swarm_id, member_id, state, seq);
"
);

/// SQL for whether the text `$name` is a member ID as `MemberId` reads one. A `GLOB` ends at a
/// NUL, so the bytes are counted too.
macro_rules! is_member_id {
    ($name:literal) => {
        concat!(
            "(typeof(",
            $name,
            ") = 'text' AND length(",
            $name,
            ") BETWEEN 1 AND 64
              AND length(CAST(",
            $name,
            " AS BLOB)) = length(",
            $name,
            ")
              AND ",
            $name,
            " GLOB '[A-Za-z0-9]*' AND ",
            $name,
            " NOT GLOB '*[^A-Za-z0-9_-]*')"
        )
    };
}

/// SQL for every member ID that a Swarm of the ledger has used, as far as the other rows
/// still tell (SPEC §14.3): whoever is or was a policy member or a generated member, or has a
/// session, an intent or a message. A message is read from its delivery row, which is written
/// and deleted with it. A parent was a member when its child was admitted or proposed, also one
/// that never bound. An ID that was only proposed is not used.
/// A name that cannot be read is left out.
macro_rules! names_in_rows {
    () => {
        concat!(
            "SELECT swarm_id, member_id FROM (
                SELECT p.swarm_id AS swarm_id,
                    CASE WHEN m.type = 'object' THEN json_extract(m.value, '$.member_id') END
                        AS member_id
                FROM policies AS p NOT INDEXED,
                    json_each(CASE WHEN json_valid(CAST(p.policy AS TEXT))
                        THEN CAST(p.policy AS TEXT) ELSE '{}' END, '$.members') AS m
                UNION SELECT swarm_id, member_id FROM lineage NOT INDEXED
                UNION SELECT swarm_id, parent_member_id FROM lineage NOT INDEXED
                UNION SELECT swarm_id, parent_member_id FROM proposals NOT INDEXED
                UNION SELECT swarm_id, member_id FROM spawn_history NOT INDEXED
                UNION SELECT swarm_id, member_id FROM intents NOT INDEXED
                UNION SELECT swarm_id, member FROM sessions NOT INDEXED
                UNION SELECT swarm, sender FROM deliveries NOT INDEXED
                UNION SELECT swarm, recipient FROM deliveries NOT INDEXED
                UNION SELECT swarm, sender FROM lanes NOT INDEXED
                UNION SELECT swarm, recipient FROM lanes NOT INDEXED)
             WHERE ",
            crate::schema::is_member_id!("member_id"),
            "
                AND swarm_id IN (SELECT swarm_id FROM swarms NOT INDEXED)"
        )
    };
}
pub(crate) use {is_member_id, names_in_rows};
