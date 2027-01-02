-- The tables of schema 23, the last one before protocol 0.4, with four Swarms. A kernel
-- of that time made these tables.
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
    terminal_at INTEGER, holder_driver_epoch INTEGER, held_remaining INTEGER, hard_end INTEGER, holder_attach_epoch INTEGER, domain_driver TEXT, domain_kind TEXT, domain_handle TEXT, stranded INTEGER NOT NULL DEFAULT 0 CHECK (stranded IN (0, 1)), lease_session_id TEXT, lease_session_epoch INTEGER, exposed INTEGER NOT NULL DEFAULT 0 CHECK (exposed IN (0, 1)), withdrawn INTEGER NOT NULL DEFAULT 0
    CHECK (withdrawn IN (0, 1)),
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
    at INTEGER NOT NULL, request_digest BLOB, auth_method TEXT, grant_id TEXT,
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
, committed_by TEXT) STRICT;
CREATE TABLE lanes (
    swarm TEXT NOT NULL,
    recipient TEXT NOT NULL,
    sender TEXT NOT NULL,
    position INTEGER NOT NULL,
    PRIMARY KEY (swarm, recipient, sender)
) STRICT;
CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;
CREATE TABLE "principals" (
    principal_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('operator', 'driver', 'observer')),
    operator TEXT REFERENCES "principals" (principal_id),
    epoch INTEGER NOT NULL,
    token_hash BLOB,
    revoked INTEGER NOT NULL,
    CHECK ((kind = 'operator') = (operator IS NULL))
) STRICT;
CREATE UNIQUE INDEX principals_by_token ON principals (token_hash)
    WHERE token_hash IS NOT NULL;
CREATE INDEX principals_by_operator ON principals (operator) WHERE operator IS NOT NULL;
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
, scope_project TEXT, scope_workspace TEXT) STRICT;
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
    body BLOB NOT NULL, codes TEXT,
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
    proposal_ref TEXT NOT NULL, run_id TEXT, ordinal INTEGER, observed_at INTEGER,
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
CREATE TABLE shadow_scope_changes (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    observed_at INTEGER NOT NULL
) STRICT;
CREATE INDEX shadow_scope_changes_by_window ON shadow_scope_changes (window_id);
CREATE INDEX shadow_attempt_stages ON shadow_observations (window_id, attempt_id)
    WHERE kind = 'stage';
CREATE TABLE shadow_lineage (
    window_id TEXT NOT NULL REFERENCES shadow_windows (window_id),
    key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    observed_at INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (window_id, key)
) STRICT;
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
, origin TEXT NOT NULL DEFAULT 'registered'
    CHECK (origin IN ('registered', 'created')), created_title TEXT, created_placement TEXT, placed_by TEXT) STRICT;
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
, principal TEXT, grant_id TEXT, begin_params BLOB, mode_revision INTEGER, policy_revision INTEGER, lineage_revision INTEGER, placement_revision INTEGER, closed_at INTEGER, abort_reason TEXT, begin_policy_digest TEXT) STRICT;
CREATE UNIQUE INDEX swarm_transitions_open ON swarm_transitions (swarm_id)
    WHERE phase IN ('fencing_in', 'draining_out');
CREATE INDEX swarm_transitions_committed ON swarm_transitions (swarm_id, committed_at)
    WHERE phase = 'committed';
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
    next_attempt_at INTEGER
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
, asked_by TEXT) STRICT;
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
, binding_kind TEXT, lease_driver TEXT, lease_attach_epoch INTEGER, pin_driver TEXT, pin_kind TEXT, placement TEXT, placed_by TEXT) STRICT;
CREATE UNIQUE INDEX intents_seq ON intents (swarm_id, seq);
CREATE TABLE switch_settlements (
    transition_id TEXT NOT NULL REFERENCES swarm_transitions (transition_id),
    item_ref TEXT NOT NULL,
    kind TEXT NOT NULL,
    disposition TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    PRIMARY KEY (transition_id, item_ref)
) STRICT;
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
CREATE INDEX proposals_pending ON proposals (swarm_id, created_at, proposal_id)
    WHERE state = 'pending';
CREATE INDEX intents_open ON intents (swarm_id, seq)
    WHERE state NOT IN ('done', 'failed', 'cancelled');
CREATE INDEX intents_by_state ON intents (swarm_id, state, seq);
CREATE INDEX intents_by_member ON intents (swarm_id, member_id, seq);
CREATE INDEX intents_by_member_state ON intents (swarm_id, member_id, state, seq);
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
CREATE TABLE driver_attachments (
    swarm_id TEXT NOT NULL,
    driver TEXT NOT NULL,
    attach_epoch INTEGER NOT NULL CHECK (attach_epoch >= 1),
    worker_generation INTEGER NOT NULL CHECK (worker_generation >= 0),
    kinds TEXT NOT NULL,
    PRIMARY KEY (swarm_id, driver)
) STRICT;
CREATE TABLE "member_launch" (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    launch_digest BLOB NOT NULL,
    prompt_digest BLOB NOT NULL,
    binding_kind TEXT NOT NULL,
    PRIMARY KEY (swarm_id, member_id, generation)
) STRICT;
CREATE INDEX deliveries_inbox ON deliveries (swarm, recipient, admission_order)
    WHERE state IN ('queued', 'dispatching', 'handed_off', 'uncertain');
CREATE TABLE used_members (
    swarm_id TEXT NOT NULL,
    member_id TEXT NOT NULL
, asked_by TEXT, restored INTEGER CHECK (restored >= 0)) STRICT;
CREATE TABLE "credentials" (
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
CREATE INDEX credentials_live_by_session ON credentials (session_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_swarm ON credentials (swarm_id) WHERE state = 'live';
CREATE INDEX credentials_live_by_issuer ON credentials (issued_by) WHERE state = 'live';
CREATE INDEX credentials_live_expiry ON credentials (expires_at) WHERE state = 'live';
CREATE INDEX credentials_dead ON credentials (swarm_id, state_at) WHERE state <> 'live';
CREATE TABLE "lineage" (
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
CREATE INDEX lineage_live ON lineage (swarm_id, member_id, generation)
    WHERE state != 'terminated';
CREATE TABLE "sessions" (
    session_id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    member TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    driver TEXT NOT NULL,
    binding BLOB NOT NULL,
    ended_at INTEGER,
    end_reason TEXT CHECK (end_reason IS NULL OR end_reason IN ('archived', 'exited', 'lost',
        'detached', 'revoked', 'terminated', 'authority_changed')),
    replaced_at INTEGER, suspended INTEGER CHECK (suspended >= 1),
    UNIQUE (swarm_id, member, epoch)
) STRICT;
CREATE INDEX sessions_open_by_driver ON sessions (driver)
    WHERE ended_at IS NULL AND replaced_at IS NULL;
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
CREATE INDEX deliveries_open ON deliveries (swarm, admission_order) WHERE (typeof(state) <> 'text' OR typeof(terminal_at) <> 'integer' OR state NOT IN ('handed_off', 'consumed', 'expired', 'failed'));
INSERT INTO swarms (swarm_id, project_id, locator, team_id) VALUES
    ('swarm_0123456789ABCDEFGHJKMNPQRS', 'proj_0123456789ABCDEFGHJKMNPQRS', 'l', 'kernel'),
    ('swarm_1123456789ABCDEFGHJKMNPQRS', 'proj_0123456789ABCDEFGHJKMNPQRS', 'l', 'native'),
    ('swarm_2123456789ABCDEFGHJKMNPQRS', 'proj_0123456789ABCDEFGHJKMNPQRS', 'l', 'created'),
    ('swarm_3123456789ABCDEFGHJKMNPQRS', 'proj_0123456789ABCDEFGHJKMNPQRS', 'l', 'no-row');
INSERT INTO swarm_authority (swarm_id, authority, native_mode, mode_revision, driver_epoch,
    worker_generation, placement_revision, registration_revision, registered_at, lineage_revision,
    origin) VALUES
    ('swarm_0123456789ABCDEFGHJKMNPQRS', 'kernel', 'off', 1, 0, 0, 0, 0, 1, 0, 'registered'),
    ('swarm_1123456789ABCDEFGHJKMNPQRS', 'native', 'off', 2, 0, 0, 0, 0, 1, 0, 'registered'),
    ('swarm_2123456789ABCDEFGHJKMNPQRS', 'kernel', 'off', 0, 0, 0, 0, 0, 1, 0, 'created');
PRAGMA user_version = 23;
