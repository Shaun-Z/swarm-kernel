//! Schema and forward-only migrations, versioned by `PRAGMA user_version`.
//!
//! The `audit` table is append-only: triggers refuse updates and deletes (SPEC §8:
//! retention never deletes audit events).

/// The schema version this build writes. A database with a higher version was
/// written by a newer kernel and is refused (no downgrade).
pub const VERSION: u32 = 2;

/// Migration `n` (index `n - 1`) moves the schema from version `n - 1` to `n`.
pub const MIGRATIONS: [&str; 2] = [V1, V2];

const V1: &str = r"
CREATE TABLE counters (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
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
    UNIQUE (swarm, node, seq),
    FOREIGN KEY (swarm, node, seq) REFERENCES messages (swarm, node, seq)
) STRICT;

CREATE INDEX deliveries_by_state ON deliveries (swarm, state, admission_order);
CREATE INDEX deliveries_due ON deliveries (expires_at)
    WHERE state IN ('queued', 'dispatching');
CREATE INDEX deliveries_terminal ON deliveries (terminal_at)
    WHERE terminal_at IS NOT NULL;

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

-- Audit rows reference swarms and deliveries by ID value, not by foreign key: they
-- outlive pruned messages. `at` is the kernel clock's wall time in UTC ms.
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

CREATE TABLE operations (
    principal TEXT NOT NULL,
    method TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    params_digest BLOB NOT NULL,
    result BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (principal, method, operation_id)
) STRICT;

CREATE TABLE swarms (
    swarm_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    locator TEXT NOT NULL,
    team_id TEXT NOT NULL,
    UNIQUE (locator, team_id)
) STRICT;

CREATE TABLE grants (
    principal TEXT NOT NULL,
    swarm_id TEXT NOT NULL REFERENCES swarms (swarm_id),
    PRIMARY KEY (principal, swarm_id)
) STRICT;

CREATE TABLE policies (
    swarm_id TEXT PRIMARY KEY REFERENCES swarms (swarm_id),
    revision INTEGER NOT NULL,
    digest TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    policy BLOB NOT NULL,
    committed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    driver TEXT NOT NULL,
    binding BLOB NOT NULL,
    UNIQUE (swarm_id, member, epoch)
) STRICT;

CREATE TABLE lanes (
    swarm TEXT NOT NULL,
    recipient TEXT NOT NULL,
    sender TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (swarm, recipient, sender)
) STRICT;
";

/// v2 (P1-8): principals and node identity (SPEC §12). Scopes stay in `grants`.
const V2: &str = r"
CREATE TABLE principals (
    principal_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('operator', 'driver')),
    operator TEXT REFERENCES principals (principal_id),
    epoch INTEGER NOT NULL,
    token_hash BLOB,
    revoked INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX principals_by_token ON principals (token_hash)
    WHERE token_hash IS NOT NULL;
CREATE INDEX principals_by_operator ON principals (operator) WHERE operator IS NOT NULL;

CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
";
