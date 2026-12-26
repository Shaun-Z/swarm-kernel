//! The tables that only the extension has.

/// They follow the tables of the core and refer to them.
pub(crate) const EXT_SCHEMA: &str = r"
CREATE TABLE paseo_swarms (
    swarm_id TEXT PRIMARY KEY REFERENCES swarms (swarm_id),
    native_mode TEXT NOT NULL,
    mode_revision INTEGER NOT NULL,
    placement_project TEXT NOT NULL,
    placement_workspace TEXT NOT NULL,
    placed_by TEXT NOT NULL,
    registration_project TEXT NOT NULL,
    registration_workspace TEXT NOT NULL,
    registration_title TEXT NOT NULL,
    registration_revision INTEGER NOT NULL,
    CHECK ((placed_by = '') = (placement_project = '')
        AND (placed_by = '') = (placement_workspace = '')),
    CHECK ((registration_revision = 0) = (registration_project = '')
        AND (registration_revision = 0) = (registration_workspace = '')
        AND (registration_revision = 0) = (registration_title = ''))
) STRICT;

CREATE TABLE paseo_intents (
    intent_id TEXT PRIMARY KEY REFERENCES intents (intent_id) ON DELETE CASCADE,
    swarm_id TEXT NOT NULL,
    placement_project TEXT NOT NULL,
    placement_workspace TEXT NOT NULL,
    placed_by TEXT NOT NULL,
    project_ref TEXT NOT NULL,
    publication_digest BLOB NOT NULL,
    CHECK ((placed_by = '') = (placement_project = '')
        AND (placed_by = '') = (placement_workspace = '')),
    CHECK (length(publication_digest) IN (0, 32)),
    CHECK (placed_by <> '' OR project_ref <> '' OR publication_digest <> x'')
) STRICT;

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
    auth_method TEXT,
    principal TEXT,
    grant_id TEXT,
    begin_params BLOB,
    mode_revision INTEGER,
    policy_revision INTEGER,
    lineage_revision INTEGER,
    placement_revision INTEGER,
    closed_at INTEGER,
    abort_reason TEXT,
    begin_policy_digest TEXT
) STRICT;
CREATE UNIQUE INDEX swarm_transitions_open ON swarm_transitions (swarm_id)
    WHERE phase IN ('fencing_in', 'draining_out');
CREATE INDEX swarm_transitions_committed ON swarm_transitions (swarm_id, committed_at)
    WHERE phase = 'committed';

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
    simulated_seq INTEGER NOT NULL,
    scope_project TEXT,
    scope_workspace TEXT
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
    fact TEXT,
    member TEXT,
    operation TEXT,
    stage TEXT,
    attempt_id TEXT,
    classification TEXT,
    body BLOB NOT NULL,
    codes TEXT,
    UNIQUE (window_id, observation_id)
) STRICT;
CREATE INDEX shadow_facts ON shadow_observations (window_id, fact, member, observed_at)
    WHERE kind = 'fact';
CREATE INDEX shadow_stage_rows ON shadow_observations (window_id, seq) WHERE kind = 'stage';
CREATE INDEX shadow_ordinals ON shadow_observations (window_id, run_id, ordinal);
CREATE INDEX shadow_attempt_stages ON shadow_observations (window_id, attempt_id)
    WHERE kind = 'stage';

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
    run_id TEXT,
    ordinal INTEGER,
    observed_at INTEGER,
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
