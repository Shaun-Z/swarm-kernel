//! Schema and forward-only migrations, versioned by `PRAGMA user_version`.
//!
//! The `audit` table is append-only: triggers refuse updates and deletes (SPEC §8:
//! retention never deletes audit events).

/// The schema version this build writes. A database with a higher version was
/// written by a newer kernel and is refused (no downgrade).
pub const VERSION: u32 = 22;
/// The first version with the table `used_members`.
pub const USED_MEMBERS: u32 = 19;

/// Migration `n` (index `n - 1`) moves the schema from version `n - 1` to `n`.
pub const MIGRATIONS: [&str; 22] = [
    V1, V2, V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21,
    V22,
];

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

/// v3 (P2-2, protocol 0.2): observer principals (SPEC §13.2) and the shadow tables
/// (SPEC §13). `principals` is rebuilt because SQLite cannot alter a CHECK
/// constraint; foreign keys stay enforced, so the new table refers to itself before
/// the rename. Shadow rows never share a transaction with delivery state and write no
/// audit events, except window open, close and discard (SPEC §13.3).
const V3: &str = r"
CREATE TABLE principals_v3 (
    principal_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('operator', 'driver', 'observer')),
    operator TEXT REFERENCES principals_v3 (principal_id),
    epoch INTEGER NOT NULL,
    token_hash BLOB,
    revoked INTEGER NOT NULL,
    CHECK ((kind = 'operator') = (operator IS NULL))
) STRICT;

INSERT INTO principals_v3 (principal_id, kind, operator, epoch, token_hash, revoked)
    SELECT principal_id, kind, operator, epoch, token_hash, revoked FROM principals
    ORDER BY operator IS NOT NULL;

DROP TABLE principals;
ALTER TABLE principals_v3 RENAME TO principals;

CREATE UNIQUE INDEX principals_by_token ON principals (token_hash)
    WHERE token_hash IS NOT NULL;
CREATE INDEX principals_by_operator ON principals (operator) WHERE operator IS NOT NULL;

-- The principal that committed the current revision (NULL for commits before v3:
-- unknown, so a window over such a revision is never baseline-trusted).
ALTER TABLE policies ADD COLUMN committed_by TEXT;

CREATE TABLE shadow_windows (
    window_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL REFERENCES swarms (swarm_id),
    observer TEXT NOT NULL,
    operator TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('open', 'closed', 'discarded')),
    opened_at INTEGER NOT NULL,
    closed_at INTEGER,
    discarded_at INTEGER,
    observed_from INTEGER,
    policy_revision INTEGER NOT NULL,
    control_revision INTEGER NOT NULL,
    mode_revision INTEGER NOT NULL,
    trust BLOB NOT NULL,
    baseline_trusted INTEGER NOT NULL,
    control_rollback INTEGER NOT NULL,
    comparator_version TEXT NOT NULL,
    policy BLOB NOT NULL,
    open_operation TEXT NOT NULL,
    close_operation TEXT,
    discard_operation TEXT,
    observations INTEGER NOT NULL,
    facts INTEGER NOT NULL,
    simulated_seq INTEGER NOT NULL
) STRICT;

CREATE INDEX shadow_windows_by_swarm ON shadow_windows (swarm_id, opened_at, window_id);
CREATE UNIQUE INDEX shadow_windows_open ON shadow_windows (swarm_id) WHERE state = 'open';

CREATE TABLE shadow_observations (
    seq INTEGER PRIMARY KEY,
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    observation_id TEXT NOT NULL,
    digest BLOB NOT NULL,
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    recorded_at INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('fact', 'stage')),
    -- facts: the fact kind and member; stages: operation, stage, attempt
    fact TEXT,
    member TEXT,
    operation TEXT,
    stage TEXT,
    attempt_id TEXT,
    classification TEXT,
    body BLOB NOT NULL,
    UNIQUE (window_id, observation_id)
) STRICT;

CREATE INDEX shadow_facts ON shadow_observations (window_id, fact, member, observed_at)
    WHERE kind = 'fact';
CREATE INDEX shadow_stage_rows ON shadow_observations (window_id, seq) WHERE kind = 'stage';
CREATE INDEX shadow_ordinals ON shadow_observations (window_id, run_id, ordinal);

CREATE TABLE shadow_attempts (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    attempt_id TEXT NOT NULL,
    state BLOB NOT NULL,
    next_deadline INTEGER,
    PRIMARY KEY (window_id, attempt_id)
) STRICT;

CREATE INDEX shadow_attempts_due ON shadow_attempts (next_deadline)
    WHERE next_deadline IS NOT NULL;

CREATE TABLE shadow_aliases (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    alias INTEGER NOT NULL,
    lineage TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    PRIMARY KEY (window_id, alias, lineage)
) STRICT;

CREATE INDEX shadow_aliases_by_run ON shadow_aliases (window_id, run_id, ordinal);

CREATE TABLE shadow_aggregates (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    operation TEXT NOT NULL,
    stage TEXT NOT NULL,
    counter TEXT NOT NULL,
    code TEXT NOT NULL,
    n INTEGER NOT NULL,
    PRIMARY KEY (window_id, operation, stage, counter, code)
) STRICT;

CREATE TABLE shadow_proposals (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    proposal_ref TEXT NOT NULL,
    PRIMARY KEY (window_id, proposal_ref)
) STRICT;

CREATE TABLE shadow_captures (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    run_id TEXT NOT NULL,
    count INTEGER NOT NULL,
    min_ordinal INTEGER NOT NULL,
    max_ordinal INTEGER NOT NULL,
    duplicates INTEGER NOT NULL,
    last_at INTEGER NOT NULL,
    PRIMARY KEY (window_id, run_id)
) STRICT;

-- Observer gaps are keyed by gap_id; kernel gaps by reason (gap_id = 'kernel:' || reason).
CREATE TABLE shadow_gaps (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    gap_id TEXT NOT NULL,
    source TEXT NOT NULL CHECK (source IN ('observer', 'kernel')),
    digest BLOB,
    reason TEXT NOT NULL,
    count INTEGER NOT NULL,
    from_ms INTEGER NOT NULL,
    to_ms INTEGER NOT NULL,
    PRIMARY KEY (window_id, gap_id)
) STRICT;
";

/// v4 (P2-7): the capture point of a pending spawn proposal, so a `spawn_approval`
/// only sees a spawn that precedes it (SPEC §13.5). Rows written by v3 keep NULLs:
/// their order is unknown and an approval does not see them.
///
/// Also (P2-7): the window's operator-supplied `scope` (both columns NULL when not
/// given),
/// stage `codes` (`,code,…,` for the `paseo.shadow.stages` `code` filter; NULL on v3 rows,
/// which that filter then never matches), the capture points of Workspace-scope
/// placement changes, and an index for the `attempt_id` filter.
const V4: &str = r"
ALTER TABLE shadow_proposals ADD COLUMN run_id TEXT;
ALTER TABLE shadow_proposals ADD COLUMN ordinal INTEGER;
ALTER TABLE shadow_proposals ADD COLUMN observed_at INTEGER;
ALTER TABLE shadow_windows ADD COLUMN scope_project TEXT;
ALTER TABLE shadow_windows ADD COLUMN scope_workspace TEXT;
ALTER TABLE shadow_observations ADD COLUMN codes TEXT;

CREATE TABLE shadow_scope_changes (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    observed_at INTEGER NOT NULL
) STRICT;

CREATE INDEX shadow_scope_changes_by_window ON shadow_scope_changes (window_id);
CREATE INDEX shadow_attempt_stages ON shadow_observations (window_id, attempt_id)
    WHERE kind = 'stage';
";

/// v5 (P2-14): the window's generated-lineage overlay (SPEC §13.5): spawns,
/// allowed members, allowed terminates and removals, with their capture points.
/// `data` is the server's encoding; the first row per key wins.
const V5: &str = r"
CREATE TABLE shadow_lineage (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (window_id, key)
) STRICT;
";

/// v6 (P3-7, protocol 0.3): the per-Swarm authority record and switch records (SPEC
/// §14.2, §14.9), the `driver_epoch` a lease was issued under, and the request
/// digest of each operation (`operation.lookup`). Swarms registered before v6 get the
/// record of a never-switched Swarm: `native`, `off`, revision 0, no registration
/// refs, registered at their first audit event (0 if none). Values are validated on
/// every read, so a row that does not parse is refused as corrupt (fail closed).
const V6: &str = r"
CREATE TABLE swarm_authority (
    swarm_id TEXT PRIMARY KEY REFERENCES swarms (swarm_id),
    authority TEXT NOT NULL,
    native_mode TEXT NOT NULL,
    mode_revision INTEGER NOT NULL,
    driver_epoch INTEGER NOT NULL,
    worker_generation INTEGER NOT NULL,
    placement_revision INTEGER NOT NULL,
    placement_project TEXT,
    placement_workspace TEXT,
    registration_project TEXT,
    registration_workspace TEXT,
    registration_title TEXT,
    registration_revision INTEGER NOT NULL,
    registered_at INTEGER NOT NULL,
    lineage_revision INTEGER NOT NULL
) STRICT;

INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision,
    driver_epoch, worker_generation, placement_revision, registration_revision,
    registered_at, lineage_revision)
SELECT swarm_id, 'native', 'off', 0, 0, 0, 0, 0,
    COALESCE((SELECT MIN(at) FROM audit WHERE audit.swarm = swarms.swarm_id), 0), 0
FROM swarms;

CREATE TABLE swarm_transitions (
    transition_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL REFERENCES swarms (swarm_id),
    operation_id TEXT NOT NULL,
    from_authority TEXT NOT NULL,
    to_authority TEXT NOT NULL,
    phase TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    drain_deadline INTEGER NOT NULL,
    committed_at INTEGER,
    auth_method TEXT
) STRICT;

-- At most one open switch per Swarm (SPEC §14.13).
CREATE UNIQUE INDEX swarm_transitions_open ON swarm_transitions (swarm_id)
    WHERE phase IN ('fencing_in', 'draining_out');
CREATE INDEX swarm_transitions_committed ON swarm_transitions (swarm_id, committed_at)
    WHERE phase = 'committed';

ALTER TABLE deliveries ADD COLUMN holder_driver_epoch INTEGER;
ALTER TABLE operations ADD COLUMN request_digest BLOB;
";

/// Version 7 (SPEC §12.4): operator passphrases, the kernel-wide attempt counter,
/// grants, and how each gated operation was authorized.
const V7: &str = r"
CREATE TABLE operator_passphrase (
    principal_id TEXT PRIMARY KEY REFERENCES principals (principal_id),
    phc TEXT NOT NULL,
    recovery_phc TEXT NOT NULL,
    format INTEGER NOT NULL,
    set_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL
) STRICT;

-- One kernel-wide row: guesses cannot be spread across operators.
CREATE TABLE operator_attempts (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    failures INTEGER NOT NULL,
    next_attempt_at INTEGER
) STRICT;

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
    consumed_at INTEGER
) STRICT;

CREATE INDEX operator_grants_open ON operator_grants (principal_id, kind)
    WHERE consumed_at IS NULL;

ALTER TABLE operations ADD COLUMN auth_method TEXT;
ALTER TABLE operations ADD COLUMN grant_id TEXT;
";

/// Kernel-owned member lifecycle (SPEC §14.4–§14.7): lineage generations, spawn
/// proposals, the automatic spawn history, lifecycle intents and approved launches.
/// `lineage_revision` stays on `swarm_authority` (this node's revision).
const V8: &str = r"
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
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;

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
    decision_grant TEXT
) STRICT;

CREATE INDEX proposals_swarm ON proposals (swarm_id, created_at);

CREATE TABLE spawn_history (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    at INTEGER NOT NULL
) STRICT;

CREATE INDEX spawn_history_at ON spawn_history (swarm_id, at);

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
    placement_project TEXT,
    placement_workspace TEXT,
    project_ref TEXT,
    publication_digest BLOB,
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
    exempt INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX intents_seq ON intents (swarm_id, seq);

CREATE TABLE member_launch (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    launch_digest BLOB NOT NULL,
    prompt_digest BLOB NOT NULL,
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
";

/// The online switch (SPEC §14.9): who began a transition, its grant, its canonical
/// begin params and the revisions it compares, how it closed, and the host's
/// settlement rows. Rows written before V9 have no detail and are refused as
/// corrupt by the switch methods (only test fixtures wrote them). The lineage table
/// is rebuilt so `grants` may be NULL: a member imported from a Role without
/// `grants` keeps the default rules instead of an expanded list.
const V9: &str = r"
CREATE TABLE lineage_v9 (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    parent_member_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    grants BLOB,
    depth INTEGER NOT NULL,
    state TEXT NOT NULL,
    origin_node TEXT NOT NULL,
    admitted_at INTEGER NOT NULL,
    activated_at INTEGER,
    activated_epoch INTEGER,
    terminated_at INTEGER,
    terminated_reason TEXT,
    terminated_by TEXT,
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
INSERT INTO lineage_v9 SELECT * FROM lineage;
DROP TABLE lineage;
ALTER TABLE lineage_v9 RENAME TO lineage;

ALTER TABLE swarm_transitions ADD COLUMN principal TEXT;
ALTER TABLE swarm_transitions ADD COLUMN grant_id TEXT;
ALTER TABLE swarm_transitions ADD COLUMN begin_params BLOB;
ALTER TABLE swarm_transitions ADD COLUMN mode_revision INTEGER;
ALTER TABLE swarm_transitions ADD COLUMN policy_revision INTEGER;
ALTER TABLE swarm_transitions ADD COLUMN lineage_revision INTEGER;
ALTER TABLE swarm_transitions ADD COLUMN placement_revision INTEGER;
ALTER TABLE swarm_transitions ADD COLUMN closed_at INTEGER;
ALTER TABLE swarm_transitions ADD COLUMN abort_reason TEXT;

CREATE TABLE switch_settlements (
    transition_id TEXT NOT NULL REFERENCES swarm_transitions (transition_id),
    item_ref TEXT NOT NULL,
    kind TEXT NOT NULL,
    disposition TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (transition_id, item_ref)
) STRICT;
";

/// The downgrade (SPEC §14.9–§14.10): the plugin definition digest a `to: native`
/// begin requires unchanged at commit (Lead ruling #1434), the manifest it freezes
/// (non-terminal deliveries and intents with their state then), and the immutable
/// hand-back records, one row per canonical item (Lead ruling #1438): no read or
/// write needs the whole record at once. An item is at most about 9 KiB except the
/// single policy item, which `max_frame` bounds. Consumption columns stay outside the
/// digest.
const V10: &str = r"
ALTER TABLE swarm_transitions ADD COLUMN begin_policy_digest TEXT;

CREATE TABLE switch_manifest (
    transition_id TEXT NOT NULL REFERENCES swarm_transitions (transition_id),
    item_ref TEXT NOT NULL,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    outcome_unknown INTEGER NOT NULL,
    PRIMARY KEY (transition_id, item_ref)
) STRICT;

CREATE TABLE handbacks (
    handback_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    transition_id TEXT,
    digest TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    lineage_count INTEGER NOT NULL,
    intents_count INTEGER NOT NULL,
    deliveries_count INTEGER NOT NULL,
    consumed_at INTEGER,
    consumer_operation_id TEXT,
    consumer TEXT
) STRICT;

CREATE INDEX handbacks_swarm ON handbacks (swarm_id);

CREATE TABLE handback_items (
    handback_id TEXT NOT NULL REFERENCES handbacks (handback_id),
    part TEXT NOT NULL,
    seq INTEGER NOT NULL,
    canonical BLOB NOT NULL,
    PRIMARY KEY (handback_id, part, seq)
) STRICT, WITHOUT ROWID;
";

/// Bounded lifecycle reads (P3-10b3, Lead task #1543): terminated lineage
/// generations, decided proposals and settled intents are retained 30 days, so the
/// per-request reads use partial indexes over the live rows only (non-terminated
/// lineage, pending proposals, non-terminal intents). The latest generation of one
/// member and the intent page by sequence use the existing primary key and
/// `intents_seq`.
const V11: &str = r"
CREATE INDEX lineage_live ON lineage (swarm_id, member_id, generation)
    WHERE state != 'terminated';
CREATE INDEX proposals_pending ON proposals (swarm_id, created_at, proposal_id)
    WHERE state = 'pending';
CREATE INDEX intents_open ON intents (swarm_id, seq)
    WHERE state NOT IN ('done', 'failed', 'cancelled');
";

/// Filtered intent pages (P3-11a, Lead ruling #1647 R3): `intent.list` filtered by
/// state, by member, or by both walks an index whose leading columns are exactly
/// its equality filters followed by `seq`, so a page reads at most `limit` rows
/// past the cursor however many retained rows do not match.
const V12: &str = r"
CREATE INDEX intents_by_state ON intents (swarm_id, state, seq);
CREATE INDEX intents_by_member ON intents (swarm_id, member_id, seq);
CREATE INDEX intents_by_member_state ON intents (swarm_id, member_id, state, seq);
";

/// Member availability (SPEC §14.15): at most one row per member that is not
/// `available`, and for a message held meanwhile the time it had left
/// (`held_remaining`) and the latest time it may get (`hard_end`). Both are NULL for
/// a message that was never held, so existing rows keep their meaning.
const V13: &str = r"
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

ALTER TABLE deliveries ADD COLUMN held_remaining INTEGER;
ALTER TABLE deliveries ADD COLUMN hard_end INTEGER;
";

/// Several drivers per Swarm (SPEC §15.4, H1-2, Lead #119 Q3).
///
/// - `driver_attachments`: one row per (Swarm, driver principal) that ever attached,
///   with its `attach_epoch` (only ever rises), its highest `worker_generation` and
///   the kinds its current or last attachment declared (a JSON array). Connections
///   stay in memory.
/// - `deliveries`: the leasing attachment's `attach_epoch`, the deduplication domain
///   `(domain_driver, domain_kind, domain_handle)` and the stranded mark (§15.9).
///   Existing rows get no domain: a bound one among them is stranded at its next
///   check, never leased into a guessed domain (refuse when uncertain).
/// - `intents`: the `binding_kind`, the leasing principal and its `attach_epoch`, and
///   the pin `(pin_driver, pin_kind)` (§15.8). An existing intent that may have run has
///   no pin, so no attachment acts on it; it ends by `abandon` or expiry.
const V14: &str = r"
CREATE TABLE driver_attachments (
    swarm_id TEXT NOT NULL,
    driver TEXT NOT NULL,
    attach_epoch INTEGER NOT NULL CHECK (attach_epoch >= 1),
    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
    kinds TEXT NOT NULL,
    PRIMARY KEY (swarm_id, driver)
) STRICT;

ALTER TABLE deliveries ADD COLUMN holder_attach_epoch INTEGER;
ALTER TABLE deliveries ADD COLUMN domain_driver TEXT;
ALTER TABLE deliveries ADD COLUMN domain_kind TEXT;
ALTER TABLE deliveries ADD COLUMN domain_handle TEXT;
ALTER TABLE deliveries ADD COLUMN stranded INTEGER NOT NULL DEFAULT 0 CHECK (stranded IN (0, 1));

ALTER TABLE intents ADD COLUMN binding_kind TEXT;
ALTER TABLE intents ADD COLUMN lease_driver TEXT;
ALTER TABLE intents ADD COLUMN lease_attach_epoch INTEGER;
ALTER TABLE intents ADD COLUMN pin_driver TEXT;
ALTER TABLE intents ADD COLUMN pin_kind TEXT;
";

/// v15 (H1-2d, SPEC §15.4 "A session ends"): a session that ended without a new
/// bind. Its epoch is no longer current; the next bind follows it. Existing sessions
/// have not ended. `sessions_open_by_driver` serves the revocation of a driver
/// principal (H1-2g), which ends every open session it owns.
///
/// The approved launch gains its `binding_kind` (SPEC §15.8 `member.reset`), and every
/// intent has one. Rows from before this version were written by 0.3, which had only
/// Paseo bindings, so they are given kind `paseo` here. That is a fact about the
/// data, not a default: afterwards `member_launch.binding_kind` is NOT NULL, the
/// kernel writes a kind on every intent, and a missing kind reads as corrupt (Lead
/// #201). `member_launch` is rebuilt because SQLite adds a NOT NULL column only with
/// a default.
///
/// A delivery lease records the exact recipient session it was issued for
/// (`lease_session_id`, `lease_session_epoch`; Lead #224 B1), so the occupancy a late
/// handoff implies never lands on a replacement session. Existing leases have none
/// and imply no occupancy.
///
/// A bind that supersedes a member's current session marks the old row
/// `replaced_at` (wall ms of the bind; Lead #224 N3), so `sessions_open_by_driver`
/// holds only current sessions: those neither ended nor replaced. Revocation reads
/// are then bounded by the sessions the principal currently owns, not by its whole
/// history. Rows replaced before this version are marked with 0 (time not recorded).
///
/// No unique index enforces SPEC §15.4 `binding_in_use` (one current session per
/// (Swarm, owner, kind, handle)): "current" is not a column (the latest epoch, not
/// ended), and a same-object reset legitimately repeats a handle in history rows.
/// The service checks it inside each binding transaction (single writer), and the
/// tests assert it as a state invariant (Lead #168).
const V15: &str = r"
ALTER TABLE sessions ADD COLUMN ended_at INTEGER;
ALTER TABLE sessions ADD COLUMN end_reason TEXT
    CHECK (end_reason IS NULL OR end_reason IN ('archived', 'exited', 'lost', 'detached',
        'revoked', 'terminated'));
ALTER TABLE sessions ADD COLUMN replaced_at INTEGER;
UPDATE sessions SET replaced_at = 0
    WHERE EXISTS (SELECT 1 FROM sessions AS t
                  WHERE t.swarm_id = sessions.swarm_id AND t.member = sessions.member
                    AND t.epoch > sessions.epoch);
CREATE INDEX sessions_open_by_driver ON sessions (driver)
    WHERE ended_at IS NULL AND replaced_at IS NULL;

CREATE TABLE member_launch_v15 (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    launch_digest BLOB NOT NULL,
    prompt_digest BLOB NOT NULL,
    binding_kind TEXT NOT NULL,
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
INSERT INTO member_launch_v15 (swarm_id, member_id, generation, launch_digest,
    prompt_digest, binding_kind)
    SELECT swarm_id, member_id, generation, launch_digest, prompt_digest, 'paseo'
    FROM member_launch;
DROP TABLE member_launch;
ALTER TABLE member_launch_v15 RENAME TO member_launch;

UPDATE intents SET binding_kind = 'paseo' WHERE binding_kind IS NULL;

ALTER TABLE deliveries ADD COLUMN lease_session_id TEXT;
ALTER TABLE deliveries ADD COLUMN lease_session_epoch INTEGER;
";

/// H1-3 (SPEC §15.5): how each Swarm came to exist. Every Swarm before this version
/// was made by `paseo.swarm.register`, so the default is exact. A Swarm made by
/// `swarm.create` records its title and its opaque placement; both stay NULL for a
/// registered one.
const V16: &str = r"
ALTER TABLE swarm_authority ADD COLUMN origin TEXT NOT NULL DEFAULT 'registered'
    CHECK (origin IN ('registered', 'created'));
ALTER TABLE swarm_authority ADD COLUMN created_title TEXT;
ALTER TABLE swarm_authority ADD COLUMN created_placement TEXT;
";

/// H1-4 (SPEC §15.3): session credentials. A row keeps the SHA-256 of its token
/// (unique: the lookup key) and never the token. `state` records its end with the time
/// in `state_at`: an observed expiry, or `revoked` with the row of the §15.3 table
/// that ended it in `end_cause`, written by the transaction that caused it.
/// `issued_by` is the issuing principal's prefixed ID; `ceiling` is canonical JSON of a grant list
/// or NULL (the member's effective grants); since V19 `null` instead of NULL.
const V17: &str = r"
CREATE TABLE credentials (
    credential_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    session_id TEXT NOT NULL,
    epoch INTEGER NOT NULL CHECK (epoch >= 1),
    ceiling BLOB,
    issued_by TEXT NOT NULL,
    issued_at INTEGER NOT NULL CHECK (issued_at >= 0),
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    state TEXT NOT NULL CHECK (state IN ('live', 'revoked', 'expired')),
    state_at INTEGER CHECK (state_at IS NULL OR state_at >= 0),
    end_cause TEXT CHECK (end_cause IS NULL OR end_cause IN
        ('revoked', 'authority_left', 'issuer_revoked', 'member_ended', 'session_ended')),
    CHECK ((state = 'live') = (state_at IS NULL)),
    CHECK ((state = 'revoked') = (end_cause IS NOT NULL))
) STRICT;
CREATE INDEX credentials_live_by_session ON credentials (session_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_swarm ON credentials (swarm_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_issuer ON credentials (issued_by) WHERE state = 'live';
CREATE INDEX credentials_live_expiry ON credentials (expires_at) WHERE state = 'live';
CREATE INDEX credentials_dead ON credentials (swarm_id, state_at) WHERE state <> 'live';
";

/// H1-5 (SPEC §15.9): whether the recipient may have seen a delivery. Before this
/// version only a lease exposed one. `deliveries_inbox` serves `message.inbox`: the
/// member's deliveries in the four states it lists, in admission order.
///
/// A deadline that an observer named can have put `next_deadline` above the largest number
/// of the protocol. Now such a value is damage, and nothing was wrong with these rows, so
/// it becomes that number, which stands for never. No other stored time came from a
/// request without a bound. Values that are damage stay as they are.
const V18: &str = r"
ALTER TABLE deliveries ADD COLUMN exposed INTEGER NOT NULL DEFAULT 0 CHECK (exposed IN (0, 1));
UPDATE deliveries SET exposed = 1 WHERE lease_epoch > 0;
UPDATE shadow_attempts SET next_deadline = 9007199254740991
    WHERE typeof(next_deadline) = 'integer' AND next_deadline > 9007199254740991;
CREATE INDEX deliveries_inbox ON deliveries (swarm, recipient, admission_order)
    WHERE state IN ('queued', 'dispatching', 'handed_off', 'uncertain');
";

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

/// DAMAGE-CONTAIN: "no ceiling" and "no grants of its own" are written out, as the JSON
/// `null`. As a missing value they could not be told from a value that was lost, and both
/// give more than any list does. Only a value that an earlier kernel left out becomes
/// `null` here; from now on a missing one is damage.
const V19: &str = concat!(
    r"
-- MEMBER-ID (ADR 261222-212328): a member ID that a Swarm has used names the same member for
-- good. No statement deletes from this table. It has no index: one that differs from its rows
-- could hide a row from a read, or keep an insert from adding it.
CREATE TABLE used_members (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL
) STRICT;
-- Before the records of spawns whose member is gone are deleted below.
INSERT INTO used_members ",
    names_in_rows!(),
    r";

CREATE TABLE credentials_v19 (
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
    end_cause TEXT CHECK (end_cause IS NULL OR end_cause IN
        ('revoked', 'authority_left', 'issuer_revoked', 'member_ended', 'session_ended')),
    CHECK ((state = 'live') = (state_at IS NULL)),
    CHECK ((state = 'revoked') = (end_cause IS NOT NULL))
) STRICT;
INSERT INTO credentials_v19
    SELECT credential_id, swarm_id, member, session_id, epoch, coalesce(ceiling, x'6E756C6C'),
        issued_by, issued_at, expires_at, token_hash, state, state_at, end_cause
    FROM credentials;
DROP TABLE credentials;
ALTER TABLE credentials_v19 RENAME TO credentials;
CREATE INDEX credentials_live_by_session ON credentials (session_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_swarm ON credentials (swarm_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_issuer ON credentials (issued_by) WHERE state = 'live';
CREATE INDEX credentials_live_expiry ON credentials (expires_at) WHERE state = 'live';
CREATE INDEX credentials_dead ON credentials (swarm_id, state_at) WHERE state <> 'live';

CREATE TABLE lineage_v19 (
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
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
INSERT INTO lineage_v19
    SELECT swarm_id, member_id, generation, parent_member_id, provider,
        coalesce(grants, x'6E756C6C'), depth, state, origin_node, admitted_at, activated_at,
        activated_epoch, terminated_at, terminated_reason, terminated_by
    FROM lineage;
DROP TABLE lineage;
ALTER TABLE lineage_v19 RENAME TO lineage;
CREATE INDEX lineage_live ON lineage (swarm_id, member_id, generation)
    WHERE state != 'terminated';
-- Until V19 retention could remove a member before the record of its spawn. A record stays
-- while its own name, or a member that may be its, cannot be read: that is damage, which the
-- start finds.
DELETE FROM spawn_history
WHERE swarm_id IN (SELECT swarm_id FROM swarms NOT INDEXED)
    AND ",
    is_member_id!("member_id"),
    r"
    AND NOT EXISTS (SELECT 1 FROM lineage AS m NOT INDEXED
        WHERE m.swarm_id = spawn_history.swarm_id AND m.member_id = spawn_history.member_id
            OR m.swarm_id NOT IN (SELECT swarm_id FROM swarms NOT INDEXED)
            OR m.swarm_id = spawn_history.swarm_id AND NOT ",
    is_member_id!("m.member_id"),
    r");

-- A session also ends with a change of authority (HANDED-BACK-SESSIONS).
CREATE TABLE sessions_v19 (
    session_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    driver TEXT NOT NULL,
    binding BLOB NOT NULL,
    ended_at INTEGER,
    end_reason TEXT CHECK (end_reason IS NULL OR end_reason IN ('archived', 'exited', 'lost',
        'detached', 'revoked', 'terminated', 'authority_changed')),
    replaced_at INTEGER,
    UNIQUE (swarm_id, member, epoch)
) STRICT;
INSERT INTO sessions_v19
    SELECT session_id, swarm_id, member, epoch, driver, binding, ended_at, end_reason, replaced_at
    FROM sessions ORDER BY rowid;
DROP TABLE sessions;
ALTER TABLE sessions_v19 RENAME TO sessions;
CREATE INDEX sessions_open_by_driver ON sessions (driver)
    WHERE ended_at IS NULL AND replaced_at IS NULL;

-- The approval of an operation also names the facts that the human was shown. The old rows
-- are not kept: they count only for the kernel that they were given to, and every start
-- deletes them.
DROP TABLE operator_grants;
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
    consumed_at INTEGER,
    facts_digest BLOB CHECK (facts_digest IS NULL OR length(facts_digest) = 32),
    CHECK ((kind = 'operation') = (facts_digest IS NOT NULL))
) STRICT;
CREATE INDEX operator_grants_open ON operator_grants (principal_id, kind)
    WHERE consumed_at IS NULL;
"
);

/// H1-6: the methods of the migration extension have new names (SPEC §15.12). A repeat of an
/// operation finds its result under the new one. The other methods of the extension store no
/// operation. A row that would meet another one stays, and the start reports its name.
const V20: &str = r"
UPDATE OR IGNORE operations NOT INDEXED SET method = 'paseo.' || method
WHERE method IN ('swarm.register', 'swarm.mode.begin', 'swarm.mode.settle', 'swarm.mode.commit',
    'swarm.mode.abort', 'shadow.window.open', 'shadow.window.close', 'shadow.window.discard',
    'placement.change');
";

/// H1-6: the `placement` that a `create` or `reset` was issued with (SPEC §15.8); an earlier
/// intent has none. And the `cleanup` of an intent of the extension has the origin
/// `placement` (§15.12). An older one took its `replay_key` from the intent that it cleans up.
/// A key can be used again once its intent has settled, so the owner is the last earlier
/// intent with the key. When that is gone, nobody can say whose the `cleanup` was: in a
/// registered Swarm it counts as the extension's, and the ledger says how many of them there
/// are. A limit: retention goes by `settled_at`, so it can delete the owner and keep an older
/// intent with the key only when the wall clock went back over a restart. Then the older one
/// is taken for the owner. The same can come from a kernel before `2d17ae0`, which deleted
/// settled intents in no order, and from damage: a last owner whose `replay_key` cannot be
/// read leaves the decision to an older one. The copy has an index of its own, because those of `intents` can
/// be damaged.
const V21: &str = r"
ALTER TABLE intents ADD COLUMN placement TEXT;

CREATE TEMP TABLE key_use AS
SELECT rowid AS of, swarm_id, replay_key, kind, seq
FROM intents NOT INDEXED;
CREATE INDEX temp.key_use_order ON key_use (swarm_id, replay_key, seq);

CREATE TEMP TABLE cleanup_origin AS
SELECT c.of AS of, c.swarm_id AS swarm_id,
    (SELECT CASE
         WHEN o.kind IN ('publish', 'workspace', 'rebind') THEN 1
         WHEN o.kind IN ('create', 'reset') THEN 0
     END
     FROM key_use AS o
     WHERE o.swarm_id = c.swarm_id AND o.replay_key = c.replay_key
         AND o.kind <> 'cleanup' AND o.seq < c.seq
     ORDER BY o.seq DESC LIMIT 1) AS hidden
FROM key_use AS c
WHERE c.kind = 'cleanup' AND c.swarm_id NOT IN
    (SELECT swarm_id FROM swarm_authority NOT INDEXED WHERE origin = 'created');

UPDATE intents NOT INDEXED SET origin = 'placement'
WHERE rowid IN (SELECT of FROM cleanup_origin WHERE hidden IS NOT 0);

INSERT INTO audit (at, swarm, kind, detail)
SELECT unixepoch() * 1000, swarm_id, 'intent.cleanup.hidden',
    'cleanups ' || count(*) || ' of unknown origin, shown only with ext.paseo'
FROM cleanup_origin WHERE hidden IS NULL GROUP BY swarm_id;

DROP TABLE cleanup_origin;
DROP TABLE key_use;
";

/// LEAKED-TOKEN-2 (SPEC §12.2 "A leaked token"). `sessions.suspended`: the number of the
/// rotation that suspended the session, from the counter `suspension`; NULL: none did, or a
/// human accepted it. A row can be suspended and also ended or replaced: then the end counts.
/// `deliveries.withdrawn`: a `handed_off` message that a stolen token vouched for.
/// `used_members.asked_by`: the drivers that asked for the member or for any member above it, as
/// `asked::to_text` writes them; NULL: nobody can say. A driver in the list that is not stored
/// makes the member count for every leaked driver. Nothing deletes a principal today; whoever
/// adds that has to look here. `used_members.restored`: the admission order that was reached
/// when an operator first started a new agent for the member. `proposals.asked_by`: the
/// drivers that asked for the proposal or for any member above it at that time.
/// An older row gets only what the ledger proves, below.
/// `placed_by`: who set the placement beside it (`PlacementOrigin`); NULL: nobody can say. An
/// older row gets it only where the last switch to `kernel` readably brought the placement:
/// nothing has raised the revision since, and an intent was issued after the commit with the
/// same pair.
const V22: &str = concat!(
    r"
ALTER TABLE sessions ADD COLUMN suspended INTEGER CHECK (suspended >= 1);
ALTER TABLE deliveries ADD COLUMN withdrawn INTEGER NOT NULL DEFAULT 0
    CHECK (withdrawn IN (0, 1));
ALTER TABLE swarm_authority ADD COLUMN placed_by TEXT;
ALTER TABLE intents ADD COLUMN placed_by TEXT;
ALTER TABLE used_members ADD COLUMN asked_by TEXT;
ALTER TABLE used_members ADD COLUMN restored INTEGER CHECK (restored >= 0);
ALTER TABLE proposals ADD COLUMN asked_by TEXT;

-- Every stored answer of `member.spawn`, with the Swarm as long as the `create` or the
-- proposal is stored that it names. No answer was ever deleted.
CREATE TEMP TABLE told AS
SELECT CASE WHEN a.principal IN (SELECT principal_id FROM principals) THEN a.principal END
        AS driver, a.name AS name,
    (SELECT swarm_id FROM swarms WHERE swarm_id = coalesce(i.swarm_id, p.swarm_id)) AS swarm_id,
    p.proposal_id AS proposal_id
FROM (SELECT principal, json_extract(answer, '$.intent_id') AS intent,
        json_extract(answer, '$.proposal.proposal_id') AS proposal,
        coalesce(json_extract(answer, '$.member.member_id'),
            json_extract(answer, '$.proposal.member_id')) AS name
    FROM (SELECT principal, CASE WHEN json_valid(CAST(result AS TEXT))
            THEN CAST(result AS TEXT) ELSE '{}' END AS answer
        FROM operations NOT INDEXED WHERE method = 'member.spawn')) AS a
LEFT JOIN intents AS i ON i.intent_id = a.intent AND i.kind = 'create' AND i.member_id = a.name
LEFT JOIN proposals AS p ON p.proposal_id = a.proposal AND p.member_id = a.name;
CREATE INDEX temp.told_name ON told (name);
CREATE INDEX temp.told_proposal ON told (proposal_id);

-- An answer or a generation that does not say all of this can be about every member that it
-- does not rule out, and an ID can have been used twice before schema 19. Nothing is proved of
-- such a member. NULL: any.
CREATE TEMP TABLE unread AS
SELECT swarm_id, name FROM told
WHERE name IS NULL OR swarm_id IS NULL OR driver IS NULL
UNION
SELECT (SELECT swarm_id FROM swarms AS s WHERE s.swarm_id = l.swarm_id),
    CASE WHEN ",
    is_member_id!("l.member_id"),
    r" THEN l.member_id END
FROM lineage AS l NOT INDEXED
WHERE l.swarm_id NOT IN (SELECT swarm_id FROM swarms) OR NOT ",
    is_member_id!("l.member_id"),
    r";

-- The stored generations, and after them the member in the policy. `brought`: by an operator,
-- with a switch to `kernel` or the policy.
CREATE TEMP TABLE made AS
SELECT l.swarm_id AS swarm_id, l.member_id AS member_id, l.parent_member_id AS parent,
    l.generation AS generation,
    EXISTS (SELECT 1 FROM swarm_transitions AS t WHERE t.swarm_id = l.swarm_id
        AND t.to_authority = 'kernel' AND t.phase = 'committed'
        AND t.committed_at = l.admitted_at) AS brought
FROM lineage AS l NOT INDEXED
UNION ALL
SELECT p.swarm_id, json_extract(m.value, '$.member_id'),
    json_extract(m.value, '$.parent_member_id'), NULL, 1
FROM policies AS p NOT INDEXED, json_each(CASE WHEN json_valid(CAST(p.policy AS TEXT))
    THEN CAST(p.policy AS TEXT) ELSE '{}' END, '$.members') AS m
WHERE m.type = 'object';

-- One that a driver asked for has one generation; one that nobody asked for was brought each
-- time. The parent is that of the first generation, else the one in the policy.
CREATE TEMP TABLE proved AS
SELECT swarm_id, member_id, parent, min(coalesce(generation, 9e18)) FROM made
WHERE NOT EXISTS (SELECT 1 FROM unread AS u
    WHERE coalesce(u.swarm_id = made.swarm_id, 1) AND coalesce(u.name = made.member_id, 1))
GROUP BY swarm_id, member_id
HAVING CASE WHEN EXISTS (SELECT 1 FROM told
        WHERE name = made.member_id AND told.swarm_id = made.swarm_id)
    THEN count(generation) = 1 ELSE min(brought) = 1 END;
CREATE INDEX temp.proved_member ON proved (swarm_id, member_id);

-- Each member with itself and all above it, up to one without a parent.
CREATE TEMP TABLE above AS
WITH RECURSIVE up (swarm_id, member_id, at) AS (
    SELECT swarm_id, member_id, member_id FROM proved
    UNION SELECT up.swarm_id, up.member_id, p.parent FROM up JOIN proved AS p
        ON p.swarm_id = up.swarm_id AND p.member_id = up.at AND p.parent IS NOT NULL)
SELECT up.*, EXISTS (SELECT 1 FROM proved AS p
    WHERE p.swarm_id = up.swarm_id AND p.member_id = up.at) AS known FROM up;
CREATE INDEX temp.above_member ON above (swarm_id, member_id);
UPDATE used_members NOT INDEXED SET asked_by =
    (SELECT json_group_array(driver) FROM (SELECT DISTINCT t.driver AS driver
        FROM above AS a JOIN told AS t ON t.name = a.at AND t.swarm_id = a.swarm_id
        WHERE a.swarm_id = used_members.swarm_id AND a.member_id = used_members.member_id
        ORDER BY t.driver))
WHERE (SELECT min(known) FROM above AS a
    WHERE a.swarm_id = used_members.swarm_id AND a.member_id = used_members.member_id) = 1;

UPDATE proposals NOT INDEXED SET asked_by =
    (SELECT json_group_array(driver) FROM (SELECT driver FROM told
            WHERE told.proposal_id = proposals.proposal_id
        UNION SELECT d.value FROM used_members AS u NOT INDEXED, json_each(u.asked_by) AS d
            WHERE u.swarm_id = proposals.swarm_id AND u.member_id = proposals.parent_member_id
        ORDER BY 1))
WHERE proposal_id IN (SELECT proposal_id FROM told)
    AND NOT EXISTS (SELECT 1 FROM told
        WHERE name IS NULL OR told.proposal_id = proposals.proposal_id AND driver IS NULL)
    AND EXISTS (SELECT 1 FROM used_members AS u NOT INDEXED
        WHERE u.swarm_id = proposals.swarm_id AND u.member_id = proposals.parent_member_id
            AND u.asked_by IS NOT NULL);
DROP TABLE above;
DROP TABLE proved;
DROP TABLE made;
DROP TABLE unread;
DROP TABLE told;

CREATE TEMP TABLE brought AS
SELECT a.swarm_id AS swarm_id, a.placement_project AS project,
    a.placement_workspace AS workspace, t.committed_at AS at
FROM swarm_authority AS a NOT INDEXED JOIN swarm_transitions AS t NOT INDEXED
    ON t.swarm_id = a.swarm_id AND t.placement_revision = a.placement_revision - 1
WHERE a.placement_project IS NOT NULL AND a.placement_workspace IS NOT NULL
    AND t.phase = 'committed' AND t.to_authority = 'kernel' AND t.committed_at IS NOT NULL;
UPDATE swarm_authority NOT INDEXED SET placed_by = 'import'
WHERE swarm_id IN (SELECT swarm_id FROM brought);
UPDATE intents NOT INDEXED SET placed_by = 'import'
WHERE EXISTS (SELECT 1 FROM brought AS b WHERE b.swarm_id = intents.swarm_id
    AND b.project = intents.placement_project AND b.workspace = intents.placement_workspace
    AND intents.issued_at >= b.at);
DROP TABLE brought;
"
);
