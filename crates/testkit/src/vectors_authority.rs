//! Protocol 0.3 vectors (`version/` and `authority/` areas, SPEC §14.1, §14.2): one
//! generic step engine over [`Harness`], with the P3-5 runner extensions 1, 2 and 8:
//! a 0.3 session and an `authority` fixture per Swarm, named connections (attach,
//! close, supersede, reconnect), and the store v6 write points.
//!
//! Every `expected` key must be consulted, so a vector the runner cannot fully
//! interpret never passes.
//!
//! # Format
//!
//! `input.fixture` takes the existing harness keys (`policy`, `principals`,
//! `sessions`, `messages`, `deliveries`, `operations`, `clock`, `config`) plus:
//!
//! - `version`: the default session version, `"0.3"` when absent.
//! - `authority`: `{swarm_id: record}`. A record overrides the native/off/0 default
//!   field by field: `authority`, `native_mode`, `mode_revision`, `driver_epoch`,
//!   `worker_generation`, `placement_revision`, `placement {project_ref,
//!   workspace_ref}`, `registration {project_ref, workspace_ref, team_title}`,
//!   `registration_revision`, `registered_at_ms`, `lineage_revision`, `transition
//!   {transition_id, operation_id, from, to, phase, started_at_ms, drain_deadline_ms,
//!   committed_at_ms?, auth_method?}`. `{"missing": true}` deletes the row and
//!   `{"unreadable": true}` stores a corrupt one; both must fail closed.
//! - `transitions`: `[{swarm_id, ...transition}]`, extra (e.g. committed) history.
//! - `operations[].pre_v6: true` stores the operation without a request digest;
//!   `deliveries[].driver_epoch` sets the lease holder's attachment epoch, and
//!   `deliveries[].attach_epoch` its `attach_epoch` (default: `driver_epoch`).
//! - Per-driver attachments (SPEC §15.4, H1-2): a `kernel` Swarm with a
//!   `driver_epoch` above 0 gets a stored attachment record for every fixture driver
//!   principal, with that epoch as `attach_epoch`, the Swarm's `worker_generation`
//!   and kind `paseo`. A 0.3 fixture with one driver then keeps `attach_epoch` equal to
//!   `driver_epoch` through its attaches, and its worker-generation rule unchanged.
//! - `deliveries[].hard_end_ms` and `held_remaining_ms` (SPEC §14.15): the hold of a
//!   delivery; with `held_remaining_ms` its `expires_at_utc_ms` must be the hard end.
//! - `sessions[].swarm_id`: the session's Swarm, the harness Swarm when absent;
//!   `sessions[].binding`: its driver binding, by default kind `paseo` with the handle
//!   `fixture-agent-<member>` (one handle per member, SPEC §15.4 `binding_in_use`).
//! - `availability`: `{member: {state, reason?, epoch?, report_id?, since_ms?,
//!   reported_at_ms?, retry_after_ms?, wait_end_ms?, probe?}}` (SPEC §14.15): stored
//!   records, written without an audit event. `member` is a member of the harness
//!   Swarm or `swarm_id/member_id`. Defaults: `unknown`, epoch 1, the fixture time,
//!   otherwise absent. No request digest matches a seeded `report_id`.
//!
//! `input.steps` run in order; each is one of:
//!
//! - a request `{name, method, params, caller | caller_role | session_of, connection?,
//!   version?, fail_point?, advance_ms?, approve?}`. `session_of: "<step>"` calls as the session
//!   principal of the credential that step issued (`session.credential.issue` or
//!   `session.open`, SPEC §15.3), whether or not it is still live; its token is not
//!   checked, because the handshake is not part of these vectors.
//!   `approve: "<operator label>"` first stores an unused grant of that operator for
//!   exactly these params, as `operator approve` does (SPEC §12.4), after `use_results`
//!   is filled in: for a request that names an ID only an earlier step knows.
//!   `params.use_cursor_from: "<step>"` takes `next_cursor` from that step's result. `params.forge_cursor_from: {step, position_hex}` keeps the 8-byte
//!   binding tag of that step's `next_cursor` and replaces everything after it with
//!   the hex bytes (a client-constructed position, SPEC §7.1; may be empty). A named `connection` keeps its principal and version across
//!   steps; after `close` the same name reopens as a new connection (a reconnect).
//!   Without `connection` every request gets a fresh one. `fail_point` arms one
//!   store write point (SQLite names; the memory store maps them to its own).
//!   `service.after_commit` fails the answer after the write is stored, and
//!   `store.reads_after_commit` every later read of the same request.
//!   `advance_ms` advances the clock (without a tick) just before the request, so
//!   `delivery.available` that came due is routed with its reply.
//! - `{name, close: "<connection>"}`: the connection closes (its attachment ends).
//! - `{name, tick: true, advance_ms?}`: the clock advances, then one service tick.
//! - `{name, restart: true, max_frame?, wall_back_ms?, fail_point?}`: the service restarts on the
//!   same store; all attachments and connections are gone. `max_frame` restarts with
//!   that frame limit (configuration lowered after data was stored). `wall_back_ms`
//!   sets the wall clock back by that much while the service is stopped. `fail_point`
//!   fails one write that the kernel makes at that start.
//! - `{name, seed_authority: {swarm_id: partial record}}`: authority records are
//!   rewritten in the fixture `authority` form (test-only; reaches states the
//!   protocol never leaves, e.g. an open window on a `kernel` Swarm).
//! - `{name, revoke: "<principal label>"}`: the stored principal is revoked in the
//!   store, as the offline CLI does (it must have been stored by the fixture).
//! - `{name, policy_tamper: true}`: a fault outside every kernel path rewrites the
//!   harness Swarm's stored policy with the next revision and the plugin definition
//!   digest `sha256:ee…ee`.
//! - `{name, forget_message_numbers: true}`: the open switch of the harness Swarm and
//!   its hand-back records are rewritten as a kernel before P3-36 stored them: no
//!   `last_native_seq` in the begin params, no `last_origin_seq` in the headers, each
//!   record's digest recomputed over what is left.
//! - `{name, offline_downgrade: {operator, params}, fail_point?}`: `swarm-kernel
//!   swarm downgrade` (SPEC §12.5) for the principal labelled `operator`, with the
//!   request file's `params` (`use_results` allowed), over the service's store
//!   with no connection. The passphrase is taken as verified (the CLI tests cover
//!   it): the step runs the pre-checks, then the transaction at the epoch they
//!   read; a committed re-run answers from its record. The result is the printed
//!   `handback_record`.
//! - `{name, swarm_show: {params: {swarm_id}}}`: `swarm-kernel swarm show` (SPEC
//!   §12.5); the result is the printed `swarm_show_record`.
//! - `{name, receipt_show: {params: {handback_id}}}` and `{name, receipt_consume:
//!   {params: {handback_id, swarm_id, operation_id, handback_digest,
//!   consumer_operation_id}}}`: `swarm receipt show` and `swarm receipt consume`
//!   (consumer `local:cli`); the result is the printed `handback_record`.
//!
//! `input.cases` (optional) runs each `{name, fixture, steps, expected}` with its
//! fixture merged over the top-level one; the top-level `expected` is then
//! `{"all_cases_match": true}`.
//!
//! `expected`:
//!
//! - `step_expectations: [{name, ...}]` with any of `closed`, `error_code`,
//!   `error_reason` (the 0.3 `data.reason`), `error_data` (the whole `data` object,
//!   exact; P3-21), `error_data_absent`, `result` (exact),
//!   `result_fields` (subset; a dotted key walks into the result and a numeric
//!   segment indexes an array, e.g. `handback.header.offline`), `result_has` /
//!   `result_absent` (keys), `same_result_as` (another step's result), `same_error_as` (another step's
//!   `error` object, field for field), `writes_nothing: true` (the store, audit
//!   included, is unchanged by the step), `swarm_ids` (`swarm.list` order), `leases` (leased
//!   delivery IDs in order), `events` (the names of the events routed with a
//!   successful reply, in order), `event_versions` (the same events with their
//!   internal routing tag, e.g. `message.state 0.3`; P3-11a), `rows_read_at_most` (the lineage,
//!   proposal, intent and session rows the step's store reads returned; P3-10b3),
//!   `availability` (as below, right after the step). An expectation that names a
//!   `tick`, `restart` or other step without a response may hold only `availability`.
//! - `authority: {swarm_id: partial record}` read back from the store at the end.
//! - `attachments: {swarm_id: {driver_id: {attach_epoch, worker_generation, kinds} |
//!   null}}`: each driver principal's stored attachment (SPEC §15.4), exact; `null`
//!   means none is stored.
//! - `ownership: {swarm_id: {members: {member: {owner, owner_attached}}, drivers:
//!   [{driver_id, attached, attach_epoch, worker_generation, binding_kinds}]}}`: the
//!   0.4 `swarm.status` ownership fields (SPEC §15.4, §15.11) through the server's
//!   internal accessor, exact (H1-7 puts them on the wire).
//! - `availability: {member: partial record | null}` (SPEC §14.15) with the fields of
//!   the fixture key, read back from the store; `null` means no record, and a field
//!   named as null must be absent.
//! - `audit_counts: {kind: n}` and `delivery_states: {delivery_id: partial state}`,
//!   a state with `state`, `outcome_unknown`, `lease_epoch`, `expires_at_ms`,
//!   `hard_end_ms` and `held_remaining_ms` (null: absent), `stranded` and `domain`
//!   (`{driver_id, kind, handle}` or null, SPEC §15.9). `delivery_states` is also
//!   allowed wherever a step expectation has `availability`.
//! - `swarm_count: n` and `origins: {swarm_id: "created" | "registered"}` (H1-3,
//!   SPEC §15.5); a step's `origin` checks the Swarm its result names. The fixture
//!   `authority` entry takes `origin: "created"` with optional `created_title` and
//!   `created_placement`.
//! - `audit_deliveries: {kind: [delivery_id | null, ..]}`: the delivery each audit
//!   row of `kind` links to, sorted (Lead #243).
//! - `audit_details: {kind: {count?, includes?: [..], excludes?: [..],
//!   max_detail_bytes?}}`: every audit row of `kind` contains each `includes`
//!   string, none of the `excludes` strings, and at most `max_detail_bytes` bytes
//!   of detail (P3-11b).
//! - `handback_counts: {step: {lineage?, intents?, deliveries?}}`: the stored item
//!   counts of the hand-back record whose `handback_id` that step returned (or, for
//!   the offline steps, whose `handback.header.handback_id` it printed).

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use swarm_kernel_core::authority::{
    AttachmentRecord, AuthMethod, Authority, AuthorityRecord, CreatedRegistration,
    HandbackPart as StorePart, NativeMode, Placement, Registration, SwarmOrigin, TransitionPhase,
    TransitionRecord,
};
use swarm_kernel_core::credential::CredentialStore;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{
    BindingKind, CredentialId, DriverId, HandbackId, OperationId, SwarmId, TransitionId,
};
use swarm_kernel_core::operator::{Grant, GrantId, GrantKind};
use swarm_kernel_core::traits::{AuthorityStore, PrincipalRef, WallMs};
use swarm_kernel_proto::authority::{AuthorityRecordWire, RegistrationWire};
use swarm_kernel_proto::envelope::{self, Envelope, ErrorWire, Method};
use swarm_kernel_proto::handback::DOWNGRADE_METHOD;
use swarm_kernel_proto::handshake::Version;
use swarm_kernel_proto::text::Digest;
use swarm_kernel_server::caller::ConnectionId;
use swarm_kernel_server::conn::{Connection, Step};
use swarm_kernel_server::event::Event;
use swarm_kernel_server::service::AFTER_COMMIT;
use swarm_kernel_server::{Caller, OfflineCheck, OfflineRequest};
use swarm_kernel_store::points::INTEGRITY;

use crate::backend::FixtureStore;
use crate::fakes::SeededRandom;
use crate::harness::{Harness, NoTokens, Response, merge, parse};
use crate::vectors::{Expect, R, Vector, check};

/// Runs a `version/` or `authority/` vector.
pub(crate) fn run<S: FixtureStore>(v: &Vector) -> R {
    match v.input.get("cases").and_then(Value::as_array) {
        Some(cases) => {
            let base = v.input.get("fixture").cloned().unwrap_or(json!({}));
            for (i, case) in cases.iter().enumerate() {
                let name = case
                    .get("name")
                    .and_then(Value::as_str)
                    .map_or_else(|| format!("case {i}"), str::to_owned);
                let fixture = merge(&base, case.get("fixture"));
                let expected = case.get("expected").ok_or(format!("{name}: expected"))?;
                run_one::<S>(&fixture, case, expected, &v.input)
                    .map_err(|m| format!("{name}: {m}"))?;
            }
            let e = Expect::new(&v.expected)?;
            e.ignore(&["all_cases_match"]);
            e.finish()
        }
        None => {
            let fixture = v.input.get("fixture").cloned().unwrap_or(json!({}));
            run_one::<S>(&fixture, &v.input, &v.expected, &v.input)
        }
    }
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string `{key}`"))
}

fn uint(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing integer `{key}`"))
}

fn opt_uint(v: &Value, key: &str, default: u64) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn version(t: &str) -> Result<Version, String> {
    t.parse().map_err(|_| format!("bad version `{t}`"))
}

// ---------------------------------------------------------------- fixtures

fn transition(v: &Value) -> Result<TransitionRecord, String> {
    Ok(TransitionRecord {
        transition_id: parse::<TransitionId>(text(v, "transition_id")?)?,
        operation_id: OperationId::parse(text(v, "operation_id")?).map_err(|_| "operation_id")?,
        from: Authority::parse(text(v, "from")?).ok_or("from")?,
        to: Authority::parse(text(v, "to")?).ok_or("to")?,
        phase: TransitionPhase::parse(text(v, "phase")?).ok_or("phase")?,
        started_at: WallMs(uint(v, "started_at_ms")?),
        drain_deadline: WallMs(uint(v, "drain_deadline_ms")?),
        committed_at: v.get("committed_at_ms").and_then(Value::as_u64).map(WallMs),
        auth_method: v
            .get("auth_method")
            .and_then(Value::as_str)
            .map(|a| AuthMethod::parse(a).ok_or("auth_method"))
            .transpose()?,
    })
}

/// An authority record from its fixture form: the `authority_record` wire fields
/// plus `registration`, `registration_revision`, `registered_at_ms` and
/// `lineage_revision`. Omitted values are those of a never-switched Swarm.
fn record(swarm: SwarmId, v: &Value) -> Result<AuthorityRecord, String> {
    let mut r =
        AuthorityRecord::registered(swarm, WallMs(opt_uint(v, "registered_at_ms", 0)), None);
    if let Some(a) = v.get("authority").and_then(Value::as_str) {
        r.authority = Authority::parse(a).ok_or("authority")?;
    }
    if let Some(m) = v.get("native_mode").and_then(Value::as_str) {
        r.native_mode = NativeMode::parse(m).ok_or("native_mode")?;
    }
    r.mode_revision = opt_uint(v, "mode_revision", 0);
    r.driver_epoch = opt_uint(v, "driver_epoch", 0);
    r.worker_generation = opt_uint(v, "worker_generation", 0);
    r.placement_revision = opt_uint(v, "placement_revision", 0);
    r.lineage_revision = opt_uint(v, "lineage_revision", 0);
    if let Some(p) = v.get("placement") {
        r.placement = Some(Placement {
            project_ref: text(p, "project_ref")?.to_owned(),
            workspace_ref: text(p, "workspace_ref")?.to_owned(),
        });
    }
    if let Some(g) = v.get("registration") {
        r.registration = Some(Registration {
            project_ref: text(g, "project_ref")?.to_owned(),
            workspace_ref: text(g, "workspace_ref")?.to_owned(),
            team_title: text(g, "team_title")?.to_owned(),
        });
    }
    r.registration_revision = opt_uint(
        v,
        "registration_revision",
        u64::from(r.registration.is_some()),
    );
    if let Some(t) = v.get("transition") {
        r.transition = Some(transition(t)?);
    }
    // H1-3: `origin: "created"` (default `registered`), with the optional
    // `created_title` and `created_placement` of its registration (SPEC §15.5).
    match v.get("origin").and_then(Value::as_str) {
        None | Some("registered") => {}
        Some("created") => {
            let opt = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
            let placement = opt("created_placement");
            // Omitted values are those of a newly created Swarm.
            if v.get("authority").is_none() {
                r.authority = Authority::Kernel;
            }
            if v.get("placement_revision").is_none() {
                r.placement_revision = u64::from(placement.is_some());
            }
            r.origin = SwarmOrigin::Created(CreatedRegistration {
                title: opt("created_title"),
                placement,
            });
        }
        Some(_) => return Err("fixture authority origin".into()),
    }
    Ok(r)
}

/// Applies `fixture.authority` (`{swarm_id: record | {"missing": true} |
/// {"unreadable": true}}`) and `fixture.transitions` (closed switches).
/// A harness over `fixture` with its 0.3 `authority` and `transitions` keys seeded,
/// as the authority runner builds it: for tests outside this crate that drive a
/// `kernel` Swarm without the step engine (the `swarm downgrade` CLI tests).
pub fn authority_harness<S: FixtureStore>(fixture: &Value) -> Result<Harness<S>, String> {
    let mut h = Harness::<S>::from_fixture(fixture)?;
    seed(&mut h, fixture)?;
    Ok(h)
}

/// The fixture's driver principals, by label order.
pub(crate) fn fixture_drivers(fixture: &Value) -> Result<Vec<DriverId>, String> {
    let mut out = Vec::new();
    for p in fixture
        .get("principals")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|m| m.values())
    {
        if p.get("kind").and_then(Value::as_str) == Some("driver") {
            out.push(parse(text(p, "id")?)?);
        }
    }
    Ok(out)
}

fn seed<S: FixtureStore>(h: &mut Harness<S>, fixture: &Value) -> R {
    if let Some(map) = fixture.get("authority").and_then(Value::as_object) {
        for (id, v) in map {
            let swarm: SwarmId = parse(id)?;
            let store = h.service.store_mut();
            if v.get("missing").and_then(Value::as_bool) == Some(true) {
                store.remove_authority(&swarm)?;
            } else if v.get("unreadable").and_then(Value::as_bool) == Some(true) {
                store.corrupt_authority(&swarm)?;
            } else {
                let r = record(swarm, v)?;
                let seeded = (r.authority == Authority::Kernel && r.driver_epoch > 0).then(|| {
                    AttachmentRecord {
                        attach_epoch: r.driver_epoch,
                        worker_generation: r.worker_generation,
                        kinds: vec![BindingKind::paseo()],
                    }
                });
                store.seed_authority(r)?;
                if let Some(a) = seeded {
                    for driver in fixture_drivers(fixture)? {
                        store.seed_attachment(&swarm, &driver, a.clone())?;
                    }
                }
            }
        }
    }
    for t in fixture
        .get("transitions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let swarm: SwarmId = parse(text(t, "swarm_id")?)?;
        h.service
            .store_mut()
            .seed_transition(&swarm, transition(t)?)?;
    }
    crate::vectors_lifecycle::seed(h, fixture)?;
    crate::vectors_availability::seed(h, fixture)
}

// ---------------------------------------------------------------- connections

struct Conn {
    id: ConnectionId,
    label: String,
    version: Version,
    open: bool,
}

struct Runner<S: FixtureStore> {
    h: Harness<S>,
    /// The session version of steps that name none (`fixture.version`, default 0.3).
    default_version: Version,
    conns: BTreeMap<String, Conn>,
    next_conn: u64,
    /// The last grant ID byte an `approve` step used: they count down, those of the
    /// fixture up.
    next_grant: u8,
    next_request: u64,
}

impl<S: FixtureStore> Runner<S> {
    fn fresh_id(&mut self) -> ConnectionId {
        self.next_conn = self.next_conn.saturating_add(1);
        ConnectionId(self.next_conn)
    }

    /// The caller of a step: `caller` label, else `caller_role`, else the operator.
    /// `session_of: "<step>"` is the session principal of the `credential_id` in that
    /// step's result.
    fn caller(
        &self,
        step: &Value,
        results: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<(String, Caller), String> {
        if let Some(from) = step.get("session_of").and_then(Value::as_str) {
            let id = results
                .get(from)
                .and_then(|r| r.get("credential_id"))
                .and_then(Value::as_str)
                .ok_or(format!("no credential_id from {from}"))?;
            let id: CredentialId = id.parse().map_err(|_| "credential_id")?;
            let credential = CredentialStore::credential(self.h.service.store(), &id)
                .map_err(|e| format!("{e:?}"))?
                .ok_or(format!("no credential {id}"))?;
            let mut c = Caller::session(id, credential.swarm);
            c.credential_epoch = Some(credential.epoch.get());
            return Ok((format!("session:{id}"), c));
        }
        if let Some(label) = step.get("caller").and_then(Value::as_str) {
            return Ok((label.to_owned(), self.h.caller(label)?));
        }
        let role = step
            .get("caller_role")
            .and_then(Value::as_str)
            .unwrap_or("operator");
        let c = self.h.by_role(role)?;
        let label = self
            .h
            .principals
            .iter()
            .find(|(_, p)| **p == c)
            .map(|(l, _)| l.clone())
            .ok_or("caller label")?;
        Ok((label, c))
    }

    /// The connection of a step. A named connection keeps its principal and version;
    /// naming one that was closed opens a new connection (a reconnect).
    fn connection(&mut self, step: &Value, label: &str) -> Result<(ConnectionId, Version), String> {
        let wanted = step
            .get("version")
            .and_then(Value::as_str)
            .map(version)
            .transpose()?;
        let Some(name) = step.get("connection").and_then(Value::as_str) else {
            return Ok((self.fresh_id(), wanted.unwrap_or(self.default_version)));
        };
        let reopen = self.conns.get(name).is_none_or(|c| !c.open);
        if reopen {
            let id = self.fresh_id();
            self.conns.insert(
                name.to_owned(),
                Conn {
                    id,
                    label: label.to_owned(),
                    version: wanted.unwrap_or(self.default_version),
                    open: true,
                },
            );
        }
        let c = self.conns.get(name).ok_or("connection")?;
        if c.label != label {
            return Err(format!("connection {name} belongs to {}", c.label));
        }
        if wanted.is_some_and(|w| w != c.version) {
            return Err(format!("connection {name} is at version {}", c.version));
        }
        Ok((c.id, c.version))
    }

    fn close(&mut self, name: &str) -> R {
        let c = self
            .conns
            .get_mut(name)
            .ok_or(format!("no connection {name}"))?;
        if c.open {
            c.open = false;
            let id = c.id;
            self.h.service.connection_closed(id);
        }
        Ok(())
    }

    /// Stores the grant that `operator approve` would write for `method` and `params`.
    fn approve(&mut self, label: &str, method: &str, params: &Value) -> R {
        use swarm_kernel_core::traits::Clock as _;
        let PrincipalRef::Operator(principal) = self.h.caller(label)?.principal else {
            return Err(format!("`{label}` is not an operator"));
        };
        let map = params.as_object().ok_or("params")?;
        self.next_grant = self.next_grant.checked_sub(1).ok_or("too many grants")?;
        let now = self.h.clock.wall();
        let instance = self.h.service.config().kernel_instance;
        let grant = Grant {
            grant_id: GrantId::from_bytes([self.next_grant; 32]),
            principal,
            node: self.h.node,
            instance: instance.ok_or("no kernel instance")?,
            kind: GrantKind::Operation,
            method: method.to_owned(),
            swarm: match map.get("swarm_id") {
                Some(_) => Some(parse(text(params, "swarm_id")?)?),
                None => None,
            },
            operation_id: Some(parse(text(params, "operation_id")?)?),
            request_digest: Some(
                swarm_kernel_proto::canonical::request_digest_bytes(method, map)
                    .map_err(|e| format!("approve: {e:?}"))?,
            ),
            issued_at: now,
            expires_at: WallMs(now.0.saturating_add(300_000)),
            consumed_at: None,
        };
        self.h.service.store_mut().seed_grant(&grant)
    }

    fn request(
        &mut self,
        step: &Value,
        results: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Response, String> {
        let (label, caller) = self.caller(step, results)?;
        let (id, version) = self.connection(step, &label)?;
        let caller = caller.on(id).at(version);
        let mut params = step.get("params").cloned().ok_or("params")?;
        if let Some(p) = params.as_object_mut()
            && let Some(from) = p.remove("use_cursor_from")
        {
            let from = from.as_str().ok_or("use_cursor_from")?;
            let cursor = results
                .get(from)
                .and_then(|r| r.get("next_cursor"))
                .cloned()
                .ok_or(format!("no next_cursor from {from}"))?;
            p.insert("cursor".into(), cursor);
        }
        if let Some(p) = params.as_object_mut()
            && let Some(forge) = p.remove("forge_cursor_from")
        {
            let from = forge
                .get("step")
                .and_then(Value::as_str)
                .ok_or("forge step")?;
            let hex = forge
                .get("position_hex")
                .and_then(Value::as_str)
                .ok_or("forge position_hex")?;
            let real = results
                .get(from)
                .and_then(|r| r.get("next_cursor"))
                .and_then(Value::as_str)
                .ok_or(format!("no next_cursor from {from}"))?;
            let bytes = swarm_kernel_proto::b64::decode(real).map_err(|_| "forge cursor")?;
            let mut forged = bytes.get(..8).ok_or("forge cursor tag")?.to_vec();
            forged.extend(hex_bytes(hex)?);
            p.insert(
                "cursor".into(),
                Value::String(swarm_kernel_proto::b64::encode(&forged)),
            );
        }
        crate::vectors_lifecycle::substitute(&mut params, results)?;
        if let Some(label) = step.get("approve").and_then(Value::as_str) {
            self.approve(label, text(step, "method")?, &params)?;
        }
        let point = match step.get("fail_point").and_then(Value::as_str) {
            // The write is stored and only its answer is lost.
            Some(AFTER_COMMIT) => Some(AFTER_COMMIT),
            // The write is stored and every later read of this request fails.
            Some("store.reads_after_commit") => Some(INTEGRITY),
            Some(name) => Some(S::write_point(name).ok_or(format!("unknown write point {name}"))?),
            None => None,
        };
        self.next_request = self.next_request.saturating_add(1);
        let payload =
            json!({"id": self.next_request, "method": text(step, "method")?, "params": params})
                .to_string();
        let mut conn = Connection::authenticated_at(caller.clone(), version);
        let (raw, events, closed) =
            match conn.on_payload(payload.as_bytes(), &SeededRandom::new(1), &NoTokens) {
                Step::Execute {
                    id: rid,
                    method,
                    params,
                } => {
                    let digest = conn.request_digest(rid);
                    match point {
                        Some(INTEGRITY) => self.h.faults.arm_after(AFTER_COMMIT, INTEGRITY),
                        Some(p) => self.h.faults.arm(p, 1),
                        None => {}
                    }
                    let reply = self
                        .h
                        .service
                        .handle_request(&caller, method, params, digest);
                    if let Some(p) = point {
                        self.h.faults.disarm(p);
                    }
                    let raw = conn.complete(rid, &reply).unwrap_or_default();
                    (raw, reply.events.clone(), reply.closes())
                }
                Step::Respond { reply, close } => (reply.unwrap_or_default(), Vec::new(), close),
                Step::Authenticated { reply, .. } => (reply, Vec::new(), false),
            };
        if closed && let Some(name) = step.get("connection").and_then(Value::as_str) {
            self.close(name)?;
        }
        let result = match envelope::decode_at(&raw, version) {
            Ok(Envelope::Response { result, .. }) => Ok(result),
            Ok(Envelope::Error { error, .. }) => Err(error),
            Ok(_) => return Err("not a response".into()),
            Err(e) => return Err(format!("undecodable response ({})", e.code())),
        };
        Ok(Response {
            raw,
            result,
            events,
            closed,
        })
    }
}

impl<S: FixtureStore> Runner<S> {
    /// The printed record of an offline step as a response (no frame, no events).
    fn printed(result: Result<serde_json::Result<Value>, KernelError>) -> Result<Response, String> {
        let result = match result {
            Ok(record) => match record {
                Ok(Value::Object(map)) => Ok(map),
                _ => return Err("the record does not encode as an object".into()),
            },
            Err(e) => Err(ErrorWire::from_error_at(&e, Version::V0_3)),
        };
        Ok(Response {
            raw: Vec::new(),
            result,
            events: Vec::new(),
            closed: false,
        })
    }

    /// `offline_downgrade`: the request, its pre-checks and the transaction.
    fn offline_downgrade(
        &mut self,
        step: &Value,
        spec: &Value,
        results: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Response, String> {
        let label = text(spec, "operator")?;
        let PrincipalRef::Operator(operator) = self.h.caller(label)?.principal else {
            return Err(format!("`{label}` is not an operator"));
        };
        let mut params = spec.get("params").cloned().ok_or("params")?;
        crate::vectors_lifecycle::substitute(&mut params, results)?;
        let Value::Object(map) = params else {
            return Err("params must be an object".into());
        };
        let request_digest =
            swarm_kernel_proto::canonical::request_digest_bytes(DOWNGRADE_METHOD, &map)
                .map_err(|e| format!("params: {e:?}"))?;
        let params = serde_json::from_value(Value::Object(map))
            .map_err(|e| format!("params are not a downgrade request: {e}"))?;
        let request = OfflineRequest {
            operator,
            params,
            request_digest,
        };
        let point = match step.get("fail_point").and_then(Value::as_str) {
            Some(name) => Some(S::write_point(name).ok_or(format!("unknown write point {name}"))?),
            None => None,
        };
        if let Some(p) = point {
            self.h.faults.arm(p, 1);
        }
        let service = &mut self.h.service;
        let result = match service.offline_check(&request) {
            Ok(OfflineCheck::Replay(record)) => Ok(*record),
            Ok(OfflineCheck::Proceed { operator_epoch }) => {
                service.offline_downgrade(&request, operator_epoch)
            }
            Err(e) => Err(e),
        };
        if let Some(p) = point {
            self.h.faults.disarm(p);
        }
        Self::printed(result.map(serde_json::to_value))
    }

    /// `swarm_show`.
    fn swarm_show(
        &mut self,
        spec: &Value,
        results: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Response, String> {
        let mut params = spec.get("params").cloned().ok_or("params")?;
        crate::vectors_lifecycle::substitute(&mut params, results)?;
        let swarm: SwarmId = parse(text(&params, "swarm_id")?)?;
        Self::printed(self.h.service.swarm_show(&swarm).map(serde_json::to_value))
    }

    /// `receipt_show` and `receipt_consume`.
    fn receipt(
        &mut self,
        spec: &Value,
        consume: bool,
        results: &BTreeMap<String, Map<String, Value>>,
    ) -> Result<Response, String> {
        let mut params = spec.get("params").cloned().ok_or("params")?;
        crate::vectors_lifecycle::substitute(&mut params, results)?;
        let id: HandbackId = parse(text(&params, "handback_id")?)?;
        if !consume {
            return Self::printed(
                self.h
                    .service
                    .handback_record(&id)
                    .map(serde_json::to_value),
            );
        }
        let swarm: SwarmId = parse(text(&params, "swarm_id")?)?;
        let operation: OperationId = parse(text(&params, "operation_id")?)?;
        let consumer: OperationId = parse(text(&params, "consumer_operation_id")?)?;
        let digest = Digest::try_from(text(&params, "handback_digest")?.to_owned())
            .map_err(|_| "handback_digest")?;
        Self::printed(
            self.h
                .service
                .handback_consume_local(&id, &swarm, &operation, &digest, &consumer)
                .map(serde_json::to_value),
        )
    }
}

// ---------------------------------------------------------------- checks

fn error_of<'a>(r: &'a Response, what: &str) -> Result<&'a ErrorWire, String> {
    r.result
        .as_ref()
        .err()
        .ok_or_else(|| format!("{what}: expected an error, got {:?}", r.ok()))
}

/// The stored origin of `swarm` (`created` or `registered`).
fn origin_of<S: FixtureStore>(h: &Harness<S>, swarm: &SwarmId) -> Result<String, String> {
    Ok(h.service
        .store()
        .authority(swarm)
        .map_err(|e| e.to_string())?
        .ok_or(format!("no authority record for {swarm}"))?
        .origin
        .as_str()
        .to_owned())
}

/// The `error` object of a response as written, `None` for a success.
fn error_body(r: &Response) -> Option<Value> {
    serde_json::from_slice::<Value>(&r.raw)
        .ok()?
        .get_mut("error")
        .map(Value::take)
}

fn check_step(w: &Value, r: &Response, results: &BTreeMap<String, Map<String, Value>>) -> R {
    let e = Expect::new(w)?;
    e.ignore(&[
        "name",
        "rows_read_at_most",
        "writes_nothing",
        "same_error_as",
        "origin",
        "availability",
        "delivery_states",
    ]);
    if let Some(want) = e.bool("closed") {
        check("closed", r.closed, want)?;
    }
    if let Some(code) = e.str("error_code") {
        let err = error_of(r, "error_code")?;
        check("error_code", err.code.0.as_str(), code)?;
        if let Some(reason) = e.str("error_reason") {
            let got = err
                .data
                .as_ref()
                .and_then(|d| d.get("reason"))
                .and_then(Value::as_str);
            check("error_reason", got, Some(reason))?;
        }
        if let Some(want) = e.get("error_data") {
            let got = err.data.clone().map(Value::Object);
            check("error_data", got.as_ref(), Some(want))?;
        }
        if e.bool("error_data_absent") == Some(true) {
            check("error data", err.data.as_ref(), None)?;
        }
        return e.finish();
    }
    let got = r
        .ok()
        .ok_or_else(|| format!("expected a result, got {:?}", r.result.as_ref().err()))?;
    if let Some(want) = e.get("result") {
        check("result", &Value::Object(got.clone()), want)?;
    }
    if let Some(want) = e.get("result_fields").and_then(Value::as_object) {
        for (k, v) in want {
            // A dotted key walks into objects, a numeric segment into arrays
            // (`handback.header.offline`).
            let mut at = got.get(k);
            if at.is_none() && k.contains('.') {
                let mut parts = k.split('.');
                at = parts.next().and_then(|first| got.get(first));
                for part in parts {
                    at = match (at, part.parse::<usize>()) {
                        (Some(Value::Array(items)), Ok(n)) => items.get(n),
                        (Some(value), _) => value.get(part),
                        (None, _) => None,
                    };
                }
            }
            check(&format!("result.{k}"), at, Some(v))?;
        }
    }
    for k in e
        .get("result_has")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let k = k.as_str().ok_or("result_has")?;
        check(&format!("result has {k}"), got.contains_key(k), true)?;
    }
    for k in e
        .get("result_absent")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let k = k.as_str().ok_or("result_absent")?;
        check(&format!("result lacks {k}"), got.contains_key(k), false)?;
    }
    if let Some(other) = e.str("same_result_as") {
        let earlier = results
            .get(other)
            .ok_or(format!("no result from {other}"))?;
        check(&format!("same result as {other}"), got, earlier)?;
    }
    if let Some(ids) = e.get("swarm_ids").and_then(Value::as_array) {
        let listed: Vec<&Value> = got
            .get("swarms")
            .and_then(Value::as_array)
            .ok_or("swarms")?
            .iter()
            .filter_map(|s| s.get("swarm_id"))
            .collect();
        check("swarm_ids", listed, ids.iter().collect())?;
    }
    if let Some(want) = e.get("events").and_then(Value::as_array) {
        let names: Vec<Value> = r
            .events
            .iter()
            .map(|ev| {
                Value::from(match ev {
                    Event::DeliveryAvailable { .. } => "delivery.available",
                    Event::LifecycleAvailable { .. } => "lifecycle.available",
                    Event::MessageState { .. } => "message.state",
                    Event::InboxAvailable { .. } => "inbox.available",
                })
            })
            .collect();
        check("events", &names, want)?;
    }
    // Each event with its internal routing tag (P3-11a, Lead ruling #1647 R2):
    // "message.state 0.3", "delivery.available 0.1", "lifecycle.available".
    if let Some(want) = e.get("event_versions").and_then(Value::as_array) {
        let tagged: Vec<Value> = r
            .events
            .iter()
            .map(|ev| {
                Value::from(match ev {
                    Event::DeliveryAvailable { min_version, .. } => {
                        format!("delivery.available {min_version}")
                    }
                    Event::LifecycleAvailable { .. } => "lifecycle.available".to_owned(),
                    Event::InboxAvailable { .. } => "inbox.available".to_owned(),
                    Event::MessageState { min_version, .. } => {
                        format!("message.state {min_version}")
                    }
                })
            })
            .collect();
        check("event_versions", &tagged, want)?;
    }
    if let Some(ids) = e.get("leases").and_then(Value::as_array) {
        let leased: Vec<&Value> = got
            .get("leases")
            .and_then(Value::as_array)
            .ok_or("leases")?
            .iter()
            .filter_map(|l| l.get("delivery_id"))
            .collect();
        check("leases", leased, ids.iter().collect())?;
    }
    e.finish()
}

/// The stored record in its fixture form, for `authority` expectations.
fn record_json<S: FixtureStore>(h: &Harness<S>, swarm: &SwarmId) -> Result<Value, String> {
    let r = h
        .service
        .store()
        .authority(swarm)
        .map_err(|e| format!("authority of {swarm}: {e}"))?
        .ok_or(format!("{swarm} is not registered"))?;
    let mut v =
        serde_json::to_value(AuthorityRecordWire::from_core(&r).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    if let Some(o) = v.as_object_mut() {
        if let Some(g) = &r.registration {
            let g = RegistrationWire::from_core(g).map_err(|e| e.to_string())?;
            o.insert(
                "registration".into(),
                serde_json::to_value(g).map_err(|e| e.to_string())?,
            );
        }
        o.insert(
            "registration_revision".into(),
            json!(r.registration_revision),
        );
        o.insert("registered_at_ms".into(), json!(r.registered_at.0));
        o.insert("lineage_revision".into(), json!(r.lineage_revision));
    }
    Ok(v)
}

fn check_final<S: FixtureStore>(h: &mut Harness<S>, e: &Expect<'_>) -> R {
    // H1-3: `swarm_count: n`, the Swarms in the store ("nothing created"), and
    // `origins: {swarm_id: "created" | "registered"}` (SPEC §15.5; internal until
    // H1-7 puts `origin` on the `swarm.list` wire).
    if let Some(n) = e.get("swarm_count").and_then(Value::as_u64) {
        let got = h.service.store().swarms().map_err(|e| e.to_string())?.len();
        check("swarm_count", u64::try_from(got).ok(), Some(n))?;
    }
    if let Some(want) = e.get("origins").and_then(Value::as_object) {
        for (id, w) in want {
            check(
                &format!("origin {id}"),
                Some(origin_of(h, &parse(id)?)?),
                w.as_str().map(str::to_owned),
            )?;
        }
    }
    // Every run: no two current sessions share (owner, kind, handle) (SPEC §15.4
    // `binding_in_use`, Lead #168), on both stores. A store that the vector made
    // unreadable on purpose has no state to check.
    let swarm = h.swarm;
    if let Ok(Some((a, b))) = h.service.duplicate_current_binding(&swarm) {
        return Err(format!(
            "binding invariant: members {a} and {b} share one current binding"
        ));
    }
    if let Some(want) = e.get("authority").and_then(Value::as_object) {
        for (id, w) in want {
            let got = record_json(h, &parse(id)?)?;
            let w = w.as_object().ok_or("authority entry")?;
            for (k, v) in w {
                check(&format!("{id}.{k}"), got.get(k), Some(v))?;
            }
            // `transition` is compared only when named; naming it as null means none.
        }
    }
    if let Some(want) = e.get("attachments").and_then(Value::as_object) {
        for (swarm, drivers) in want {
            let swarm: SwarmId = parse(swarm)?;
            for (driver, w) in drivers.as_object().ok_or("attachments entry")? {
                let got = h
                    .service
                    .store()
                    .attachment(&swarm, &parse(driver)?)
                    .map_err(|e| format!("attachment {swarm} {driver}: {e:?}"))?
                    .map(|a| {
                        json!({"attach_epoch": a.attach_epoch,
                            "worker_generation": a.worker_generation,
                            "kinds": a.kinds.iter().map(|k| k.as_str()).collect::<Vec<_>>()})
                    })
                    .unwrap_or(Value::Null);
                check(&format!("attachment {swarm} {driver}"), Some(&got), Some(w))?;
            }
        }
    }
    if let Some(want) = e.get("ownership").and_then(Value::as_object) {
        for (swarm, w) in want {
            let swarm: SwarmId = parse(swarm)?;
            let o = h
                .service
                .swarm_ownership(&swarm)
                .map_err(|e| format!("ownership {swarm}: {}", e.code()))?;
            let members: Map<String, Value> = o
                .members
                .iter()
                .map(|(m, s)| {
                    (
                        m.to_string(),
                        json!({"owner": s.owner.to_string(), "owner_attached": s.owner_attached}),
                    )
                })
                .collect();
            let drivers: Vec<Value> = o
                .drivers
                .iter()
                .map(|d| {
                    json!({"driver_id": d.driver_id.to_string(), "attached": d.attached,
                        "attach_epoch": d.attach_epoch, "worker_generation": d.worker_generation,
                        "binding_kinds": d.binding_kinds.iter().map(|k| k.as_str())
                            .collect::<Vec<_>>()})
                })
                .collect();
            let got = json!({"members": members, "drivers": drivers});
            check(&format!("ownership {swarm}"), Some(&got), Some(w))?;
        }
    }
    if let Some(want) = e.get("audit_counts").and_then(Value::as_object) {
        let rows = h.service.store().audit_view();
        for (kind, n) in want {
            let count = rows.iter().filter(|r| r.3 == *kind).count();
            check(
                &format!("audit {kind}"),
                u64::try_from(count).ok(),
                n.as_u64(),
            )?;
        }
    }
    // Lead #243: the delivery each audit row of a kind links to, sorted; `null` is a
    // row with no delivery.
    if let Some(want) = e.get("audit_deliveries").and_then(Value::as_object) {
        let rows = h.service.store().audit_view();
        for (kind, w) in want {
            let mut got: Vec<Value> = rows
                .iter()
                .filter(|r| r.3 == *kind)
                .map(|r| r.2.clone().map_or(Value::Null, Value::String))
                .collect();
            got.sort_by_key(Value::to_string);
            check(
                &format!("audit_deliveries {kind}"),
                Some(&Value::Array(got)),
                Some(w),
            )?;
        }
    }
    // P3-11b: what audit rows of a kind hold. Every row of `kind` must contain each
    // `includes` string and no `excludes` string, with at most `max_detail_bytes`
    // bytes of detail; `count` (optional) is the number of such rows.
    if let Some(want) = e.get("audit_details").and_then(Value::as_object) {
        let rows = h.service.store().audit_details();
        for (kind, w) in want {
            let details: Vec<&String> = rows
                .iter()
                .filter(|(k, _)| k == kind)
                .map(|(_, d)| d)
                .collect();
            if let Some(n) = w.get("count").and_then(Value::as_u64) {
                check(
                    &format!("audit_details {kind} count"),
                    u64::try_from(details.len()).ok(),
                    Some(n),
                )?;
            }
            let strings = |key: &str| -> Vec<&str> {
                w.get(key)
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default()
            };
            let max = w.get("max_detail_bytes").and_then(Value::as_u64);
            for d in &details {
                for inc in strings("includes") {
                    if !d.contains(inc) {
                        return Err(format!("audit_details {kind}: a row lacks {inc:?}"));
                    }
                }
                for exc in strings("excludes") {
                    if d.contains(exc) {
                        return Err(format!("audit_details {kind}: a row holds {exc:?}"));
                    }
                }
                if max.is_some_and(|m| u64::try_from(d.len()).unwrap_or(u64::MAX) > m) {
                    return Err(format!(
                        "audit_details {kind}: a detail of {} bytes exceeds {max:?}",
                        d.len()
                    ));
                }
            }
        }
    }
    crate::vectors_lifecycle::check_final(h, e)?;
    if let Some(want) = e.get("availability") {
        crate::vectors_availability::check_records(h, want)?;
    }
    if let Some(states) = e.get("delivery_states") {
        crate::vectors_service::check_states(h, states)?;
    }
    // SPEC §12.4: `grants: {grant_id: {"exists": bool, "consumed": bool}}`.
    if let Some(want) = e.get("grants").and_then(Value::as_object) {
        let all = h.service.store().all_grants()?;
        for (id, w) in want {
            let g = all.iter().find(|g| g.grant_id.to_string() == *id);
            if let Some(exists) = w.get("exists").and_then(Value::as_bool) {
                check(
                    &format!("grant {id} exists"),
                    Some(g.is_some()),
                    Some(exists),
                )?;
            }
            if let Some(consumed) = w.get("consumed").and_then(Value::as_bool) {
                let g = g.ok_or(format!("grant {id} does not exist"))?;
                check(
                    &format!("grant {id} consumed"),
                    Some(g.consumed_at.is_some()),
                    Some(consumed),
                )?;
            }
        }
    }
    // `operation_auth: [{caller, method, operation_id, auth_method, grant_id?}]`: how
    // each committed operation was authorized (null when it was not gated); `method`
    // may be `swarm.downgrade` for an offline downgrade.
    if let Some(want) = e.get("operation_auth").and_then(Value::as_array) {
        for w in want {
            // `swarm.downgrade` is the offline downgrade's key (not a wire method).
            let method = match text(w, "method")? {
                DOWNGRADE_METHOD => DOWNGRADE_METHOD,
                other => Method::parse(other)
                    .ok_or("operation_auth method")?
                    .as_str(),
            };
            let key = swarm_kernel_core::traits::OperationKey {
                principal: h.principal_ref(text(w, "caller")?)?,
                method,
                operation_id: parse(text(w, "operation_id")?)?,
            };
            let op = swarm_kernel_core::traits::ControlStore::operation(h.service.store(), &key)
                .map_err(|e| e.to_string())?
                .ok_or(format!(
                    "operation {} not committed",
                    key.operation_id.as_str()
                ))?;
            let label = format!("{} auth", key.operation_id.as_str());
            check(
                &format!("{label} method"),
                op.auth.map(|a| json!(a.method.as_str())).as_ref(),
                w.get("auth_method").filter(|v| !v.is_null()),
            )?;
            if let Some(g) = w.get("grant_id") {
                check(
                    &format!("{label} grant_id"),
                    op.auth
                        .and_then(|a| a.grant)
                        .map(|g| json!(g.to_string()))
                        .as_ref(),
                    Some(g).filter(|v| !v.is_null()),
                )?;
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- engine

/// Runs a step that gives no response; `false` when `step` is another kind of step.
/// A restart replaces the runner, so it goes in and out by value.
fn silent_step<S: FixtureStore>(
    mut runner: Runner<S>,
    step: &Value,
) -> Result<(Runner<S>, bool), String> {
    let name = text(step, "name")?;
    if let Some(conn) = step.get("close").and_then(Value::as_str) {
        runner.close(conn)?;
        return Ok((runner, true));
    }
    if step.get("tick").and_then(Value::as_bool) == Some(true) {
        let ms = opt_uint(step, "advance_ms", 0);
        runner.h.clock.advance(ms);
        runner.h.tick()?;
        return Ok((runner, true));
    }
    if step.get("policy_tamper").and_then(Value::as_bool) == Some(true) {
        // A fault outside every kernel path: the stored policy gets the next
        // revision and another plugin definition digest (Lead ruling #1434).
        let swarm = runner.h.swarm;
        let store = runner.h.service.store_mut();
        let mut p = swarm_kernel_core::traits::ControlStore::policy(&*store, &swarm)
            .map_err(|e| format!("{name}: policy_tamper: {e}"))?
            .ok_or(format!("{name}: policy_tamper: no policy"))?;
        p.revision = p.revision.saturating_add(1);
        p.digest = format!("sha256:{}", "ee".repeat(32));
        store
            .seed_policy(p)
            .map_err(|e| format!("{name}: policy_tamper: {e}"))?;
        return Ok((runner, true));
    }
    if step.get("forget_message_numbers").and_then(Value::as_bool) == Some(true) {
        forget_message_numbers(&mut runner.h)
            .map_err(|e| format!("{name}: forget_message_numbers: {e}"))?;
        return Ok((runner, true));
    }
    // `seed_authority: {swarm_id: partial record}` rewrites authority records
    // mid-run, in the fixture `authority` form (test-only; P3-11a): it reaches
    // states the protocol never leaves, such as an open window on a `kernel`
    // Swarm.
    if let Some(map) = step.get("seed_authority").and_then(Value::as_object) {
        for (id, v) in map {
            let swarm: SwarmId = parse(id)?;
            let r = record(swarm, v).map_err(|e| format!("{name}: seed_authority: {e}"))?;
            runner
                .h
                .service
                .store_mut()
                .seed_authority(r)
                .map_err(|e| format!("{name}: seed_authority: {e}"))?;
        }
        return Ok((runner, true));
    }
    if let Some(label) = step.get("revoke").and_then(Value::as_str) {
        let id = runner
            .h
            .principals
            .get(label)
            .ok_or_else(|| format!("{name}: revoke names no principal `{label}`"))?
            .principal;
        // The `principal revoke` command's path (SPEC §15.4 "Revoking a driver
        // principal"): the sessions end in the revocation's transaction.
        match runner.h.service.revoke_principal(&id) {
            Ok(_) => {}
            Err(KernelError::NotFound) => {
                return Err(format!("{name}: revoke: `{label}` is not stored"));
            }
            Err(e) => return Err(format!("{name}: revoke: {e}")),
        }
        return Ok((runner, true));
    }
    if step.get("restart").and_then(Value::as_bool) == Some(true) {
        // A restart drops every connection with the process.
        for c in runner.conns.values_mut() {
            c.open = false;
        }
        let Runner {
            h, default_version, ..
        } = runner;
        if let Some(ms) = step.get("wall_back_ms").and_then(Value::as_u64) {
            let now = swarm_kernel_core::traits::Clock::wall(&*h.clock);
            h.clock.set_wall(WallMs(now.0.saturating_sub(ms)));
        }
        let point = match step.get("fail_point").and_then(Value::as_str) {
            Some(n) => Some(S::write_point(n).ok_or(format!("{name}: unknown write point {n}"))?),
            None => None,
        };
        let faults = h.faults.clone();
        if let Some(p) = point {
            faults.arm(p, 1);
        }
        let h = match step.get("max_frame").and_then(Value::as_u64) {
            Some(m) => {
                let m = usize::try_from(m).map_err(|_| format!("{name}: max_frame"))?;
                h.restart_with(|c| c.max_frame = m)?
            }
            None => h.restart()?,
        };
        if let Some(p) = point {
            faults.disarm(p);
        }
        runner = Runner {
            h,
            default_version,
            conns: BTreeMap::new(),
            next_conn: 1_000_000,
            next_grant: u8::MAX,
            next_request: 0,
        };
        return Ok((runner, true));
    }
    Ok((runner, false))
}

fn run_one<S: FixtureStore>(
    fixture: &Value,
    input: &Value,
    expected: &Value,
    vector_input: &Value,
) -> R {
    let mut h = Harness::<S>::from_fixture(fixture)?;
    seed(&mut h, fixture)?;
    let default_version = version(
        fixture
            .get("version")
            .or_else(|| vector_input.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("0.3"),
    )?;
    let mut runner = Runner {
        h,
        default_version,
        conns: BTreeMap::new(),
        next_conn: 0,
        next_grant: u8::MAX,
        next_request: 0,
    };
    let exp = Expect::new(expected)?;
    let mut want: BTreeMap<&str, &Value> = BTreeMap::new();
    for w in exp
        .get("step_expectations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        want.insert(text(w, "name")?, w);
    }
    let steps = input
        .get("steps")
        .and_then(Value::as_array)
        .ok_or("missing `steps`")?;
    let names: Vec<&str> = steps
        .iter()
        .filter_map(|s| s.get("name")?.as_str())
        .collect();
    if let Some(orphan) = want.keys().find(|n| !names.contains(*n)) {
        return Err(format!("step expectation `{orphan}` names no step"));
    }
    let mut results: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut errors: BTreeMap<String, Value> = BTreeMap::new();
    for step in steps {
        let name = text(step, "name")?;
        let silent;
        (runner, silent) = silent_step(runner, step)?;
        if silent {
            if let Some(w) = want.get(name) {
                let e = Expect::new(w)?;
                e.ignore(&["name"]);
                if let Some(records) = e.get("availability") {
                    crate::vectors_availability::check_records(&runner.h, records)
                        .map_err(|m| format!("{name}: {m}"))?;
                }
                if let Some(states) = e.get("delivery_states") {
                    crate::vectors_service::check_states(&runner.h, states)
                        .map_err(|m| format!("{name}: {m}"))?;
                }
                e.finish().map_err(|m| format!("{name}: {m}"))?;
            }
            continue;
        }
        // `advance_ms` on a request: the clock advances (no tick) just before it,
        // so events that came due are routed with its reply (P3-11a).
        if let Some(ms) = step.get("advance_ms").and_then(Value::as_u64) {
            runner.h.clock.advance(ms);
        }
        let rows_before = runner.h.service.store().rows_read();
        let snapshot_before = want
            .get(name)
            .and_then(|w| w.get("writes_nothing"))
            .map(|_| runner.h.service.store().snapshot_text());
        let r = if let Some(spec) = step.get("offline_downgrade") {
            runner.offline_downgrade(step, spec, &results)
        } else if let Some(spec) = step.get("swarm_show") {
            runner.swarm_show(spec, &results)
        } else if let Some(spec) = step.get("receipt_show") {
            runner.receipt(spec, false, &results)
        } else if let Some(spec) = step.get("receipt_consume") {
            runner.receipt(spec, true, &results)
        } else {
            runner.request(step, &results)
        }
        .map_err(|m| format!("{name}: {m}"))?;
        if let Some(w) = want.get(name) {
            // `rows_read_at_most: n`: the step's lineage, proposal, intent and
            // session reads returned at most `n` rows (P3-10b3 bounded reads; a
            // row count, not timing).
            if let Some(max) = w.get("rows_read_at_most") {
                let max = max.as_u64().ok_or(format!("{name}: rows_read_at_most"))?;
                let read = runner
                    .h
                    .service
                    .store()
                    .rows_read()
                    .saturating_sub(rows_before);
                if read > max {
                    return Err(format!("{name}: rows read {read}, expected at most {max}"));
                }
            }
            check_step(w, &r, &results).map_err(|m| format!("{name}: {m}"))?;
            // `writes_nothing: true`: the store, audit included, is as before the
            // step (Lead #238 N4).
            if let Some(before) = snapshot_before {
                let after = runner.h.service.store().snapshot_text();
                if after != before {
                    return Err(format!("{name}: the step changed the store"));
                }
            }
            // `origin: "created"` on a `swarm.create` step: the stored origin of the
            // Swarm its result names (H1-3).
            if let Some(o) = w.get("origin").and_then(Value::as_str) {
                let id = r
                    .result
                    .as_ref()
                    .ok()
                    .and_then(|m| m.get("swarm_id"))
                    .and_then(Value::as_str)
                    .ok_or(format!("{name}: origin needs a result with swarm_id"))?;
                check(
                    &format!("{name}: origin"),
                    origin_of(&runner.h, &parse(id)?)?,
                    o.to_owned(),
                )?;
            }
            // `same_error_as: step`: the error object equals that earlier step's,
            // field for field (code, message and data).
            if let Some(other) = w.get("same_error_as").and_then(Value::as_str) {
                let earlier = errors
                    .get(other)
                    .ok_or(format!("{name}: no error from {other}"))?;
                check(
                    &format!("{name}: same error as {other}"),
                    error_body(&r).as_ref(),
                    Some(earlier),
                )?;
            }
            if let Some(records) = w.get("availability") {
                crate::vectors_availability::check_records(&runner.h, records)
                    .map_err(|m| format!("{name}: {m}"))?;
            }
            if let Some(states) = w.get("delivery_states") {
                crate::vectors_service::check_states(&runner.h, states)
                    .map_err(|m| format!("{name}: {m}"))?;
            }
        }
        if let Some(map) = r.ok() {
            results.insert(name.to_owned(), map.clone());
        }
        if let Some(body) = error_body(&r) {
            errors.insert(name.to_owned(), body);
        }
    }
    check_final(&mut runner.h, &exp)?;
    check_handback_counts(&runner.h, &exp, &results)?;
    exp.finish()
}

/// `forget_message_numbers`: see the module documentation.
fn forget_message_numbers<S: FixtureStore>(h: &mut Harness<S>) -> R {
    let without = |bytes: &[u8], field: &str| -> Result<Vec<u8>, String> {
        let mut v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        v.as_object_mut()
            .and_then(|o| o.remove(field))
            .ok_or(format!("{field} is not stored"))?;
        swarm_kernel_proto::canonical::to_vec(&v).map_err(|e| format!("{e:?}"))
    };
    let swarm = h.swarm;
    let store = h.service.store_mut();
    let open = AuthorityStore::authority(&*store, &swarm)
        .map_err(|e| e.to_string())?
        .and_then(|r| r.transition);
    if let Some(t) = open {
        let d = AuthorityStore::transition_detail(&*store, &t.transition_id)
            .map_err(|e| e.to_string())?
            .ok_or("no transition detail")?;
        store.set_begin_params(
            &t.transition_id,
            without(&d.begin_params, "last_native_seq")?,
        )?;
    }
    for id in AuthorityStore::handbacks_of(&*store, &swarm).map_err(|e| e.to_string())? {
        let items = |part| {
            AuthorityStore::handback_items(&*store, &id, part, 0, 10_000).map_err(|e| e.to_string())
        };
        let header = items(StorePart::Header)?.pop().ok_or("no header")?;
        let header = without(&header, "last_origin_seq")?;
        let digest = swarm_kernel_proto::handback::handback_digest(
            &header,
            &items(StorePart::Policy)?.pop().ok_or("no policy")?,
            items(StorePart::Lineage)?.iter().map(Vec::as_slice),
            items(StorePart::Intents)?.iter().map(Vec::as_slice),
            items(StorePart::Deliveries)?.iter().map(Vec::as_slice),
        );
        store.set_handback_header(&id, header, digest.as_str())?;
    }
    Ok(())
}

/// `handback_counts: {step: {lineage, intents, deliveries}}`: the stored item counts
/// of the hand-back record whose `handback_id` step `step` returned (SPEC §14.10).
fn check_handback_counts<S: FixtureStore>(
    h: &Harness<S>,
    e: &Expect<'_>,
    results: &BTreeMap<String, Map<String, Value>>,
) -> R {
    let Some(want) = e.get("handback_counts").and_then(Value::as_object) else {
        return Ok(());
    };
    for (step, w) in want {
        let id = results
            .get(step)
            .and_then(|r| {
                r.get("handback_id").or_else(|| {
                    r.get("handback")
                        .and_then(|h| h.get("header"))
                        .and_then(|h| h.get("handback_id"))
                })
            })
            .and_then(Value::as_str)
            .ok_or(format!(
                "handback_counts: step {step} returned no handback_id"
            ))?;
        let id: HandbackId = parse(id)?;
        let meta = AuthorityStore::handback(h.service.store(), &h.swarm, &id)
            .map_err(|e| e.to_string())?
            .ok_or(format!("handback_counts: {id} is not stored"))?;
        for (part, got) in [
            ("lineage", meta.lineage),
            ("intents", meta.intents),
            ("deliveries", meta.deliveries),
        ] {
            if let Some(n) = w.get(part) {
                check(&format!("handback {step} {part}"), Some(got), n.as_u64())?;
            }
        }
    }
    Ok(())
}

/// Lowercase or uppercase hex, two digits per byte (`forge_cursor_from`).
fn hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len().checked_rem(2) != Some(0) {
        return Err("position_hex has an odd length".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            hex.get(i..i.saturating_add(2))
                .and_then(|d| u8::from_str_radix(d, 16).ok())
                .ok_or_else(|| "position_hex is not hex".to_owned())
        })
        .collect()
}
