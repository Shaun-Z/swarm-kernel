//! A service over [`MemoryStore`] with a manual clock, seeded randomness and
//! failpoints, built from a vector `fixture` (the convention in
//! `protocol/vectors/REPORT.md`, P1-3e). Requests go through the real
//! [`Connection`], so envelope rules, role checks and params parsing are exercised.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use swarm_kernel_core::authority::AuthorityRecord;
use swarm_kernel_core::availability::Hold;
use swarm_kernel_core::binding::{DedupDomain, DeliveryDomain, LeaseSession, SessionOwner};
use swarm_kernel_core::delivery::{DeliveryState, DeliveryStatus};
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{
    BindingKind, DeliveryId, DriverId, Epoch, Handle, MessageId, NodeId, ObserverId, OperatorId,
    ProjectId, Seq, SessionId, SwarmId,
};
use swarm_kernel_core::operator::{
    Acceptance, GateKind, Grant, GrantId, GrantKind, OperatorStore, PassphraseRecord, Secret,
    SeenSession, StoredHash, Verified, gate_kind,
};
use swarm_kernel_core::traits::{
    DeliveryRecord, DriverRef, OperationKey, OperationRecord, PolicyRecord, PrincipalRef,
    PrincipalStore, SessionRecord, StoreError, SwarmRecord, WallMs,
};
use swarm_kernel_proto::adopt::AdoptRecord;
use swarm_kernel_proto::envelope::{self, Envelope, ErrorWire, Method};
use swarm_kernel_proto::ext_paseo::handback::HandbackRecordOutput;
use swarm_kernel_proto::preauth::{Login, TokenVerifier};
use swarm_kernel_proto::wire::{DriverBinding, PolicyWire};
use swarm_kernel_server::caller::ConnectionId;
use swarm_kernel_server::conn::{Connection, Step};
use swarm_kernel_server::service::operation_digest;
use swarm_kernel_server::{AdoptView, Caller, Config, Event, OfflineRequest, Service};
use swarm_kernel_store::{SqliteStore, StoreMemory};

use crate::audit_kinds::is_the_kernels;
use crate::backend::{self, DirGuard, FixtureStore};
use crate::compared_events::has_its_form;
use crate::fakes::{Failpoints, FixedRandom, ManualClock, SeededRandom};
use crate::known_ends;
use crate::store::MemoryStore;

/// A distinct token hash per fixture principal (no token is ever issued for it).
fn sha_placeholder(id: &PrincipalRef) -> [u8; 32] {
    // Principal IDs are 30 to 31 ASCII bytes: copying them keeps hashes distinct.
    let mut out = [0u8; 32];
    for (o, b) in out.iter_mut().zip(id.to_string().bytes()) {
        *o = b;
    }
    out
}

/// A different randomness seed per service instance, so a service restarted over the
/// same store (or a second process) never draws identifiers already used.
fn next_seed() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEED: AtomicU64 = AtomicU64::new(0x5EED);
    let pid = u64::from(std::process::id());
    SEED.fetch_add(1, Ordering::Relaxed) ^ (pid << 32)
}

pub const SWARM: &str = "swarm_0123456789ABCDEFGHJKMNPQRS";
pub const NODE: &str = "node_0123456789ABCDEFGHJKMNPQRS";
/// The fixture kernel's `kernel_instance_id`; a restart moves to the next one.
pub const INSTANCE: &str = "inst_0123456789ABCDEFGHJKMNPQRS";

/// A decoded response.
#[derive(Clone, Debug)]
pub struct Response {
    /// The response frame payload as written (empty if none was written).
    pub raw: Vec<u8>,
    pub result: Result<Map<String, Value>, ErrorWire>,
    pub events: Vec<Event>,
    pub closed: bool,
}

impl Response {
    pub fn code(&self) -> Option<&'static str> {
        self.result.as_ref().err().map(|e| e.code.0.as_str())
    }

    pub fn ok(&self) -> Option<&Map<String, Value>> {
        self.result.as_ref().ok()
    }
}

/// Token verification is not part of the service layer.
#[derive(Debug)]
pub struct NoTokens;

impl TokenVerifier for NoTokens {
    fn verify(&self, _token: &[u8; 32]) -> Result<Login, KernelError> {
        Err(KernelError::Unauthenticated)
    }
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key)
        .ok_or_else(|| format!("fixture: missing `{key}`"))
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    field(v, key)?
        .as_str()
        .ok_or_else(|| format!("fixture: `{key}` is not a string"))
}

fn uint(v: &Value, key: &str) -> Result<u64, String> {
    field(v, key)?
        .as_u64()
        .ok_or_else(|| format!("fixture: `{key}` is not an integer"))
}

fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub fn parse<T: std::str::FromStr>(t: &str) -> Result<T, String> {
    t.parse().map_err(|_| format!("bad identifier `{t}`"))
}

/// The deduplication domain of a fixture delivery (SPEC §15.9). `domain`:
/// `{driver_id, kind, handle}` or `null` sets it; without it a leased delivery
/// (a `lease_holder`, or `lease_epoch` above 0) records the binding of its
/// recipient's fixture session of the highest epoch and its `lease_holder`, or else
/// that session's owner, as a lease to that session would have recorded it.
/// `lease_session`: `{session_id, epoch}` or `null` sets the session the lease was
/// issued for (Lead #224 B1); without it a delivery with a domain records that
/// fixture session when its domain is the one that session's lease would record.
/// `stranded` (default false) sets the mark.
fn fixture_domain(
    fixture: &Value,
    d: &Value,
    swarm: SwarmId,
    recipient: &str,
    holder: Option<DriverId>,
) -> Result<DeliveryDomain, String> {
    let stranded = d.get("stranded").and_then(Value::as_bool).unwrap_or(false);
    let latest = list(fixture, "sessions")
        .iter()
        .filter(|s| s.get("member_id").and_then(Value::as_str) == Some(recipient))
        .filter(|s| {
            s.get("swarm_id")
                .and_then(Value::as_str)
                .map_or(Ok(true), |id| parse::<SwarmId>(id).map(|id| id == swarm))
                .unwrap_or(false)
        })
        .max_by_key(|s| s.get("epoch").and_then(Value::as_u64));
    // The domain a lease to the latest fixture session would record.
    let derived = match latest {
        None => None,
        Some(s) => {
            let principal = match holder {
                Some(h) => h,
                None => parse(text(s, "driver_id")?)?,
            };
            let binding: DriverBinding = match s.get("binding") {
                Some(b) => serde_json::from_value(b.clone()),
                None => serde_json::from_value(
                    json!({"kind": "paseo", "handle": format!("fixture-agent-{recipient}")}),
                ),
            }
            .map_err(|e| format!("fixture session binding: {e}"))?;
            Some(DedupDomain {
                principal,
                kind: binding.kind.0,
                handle: binding.handle.0,
            })
        }
    };
    let domain = match d.get("domain") {
        Some(Value::Null) => None,
        Some(x) => Some(DedupDomain {
            principal: parse(text(x, "driver_id")?)?,
            kind: BindingKind::parse(text(x, "kind")?).map_err(|e| format!("domain kind: {e}"))?,
            handle: Handle::parse(text(x, "handle")?).map_err(|e| format!("domain handle: {e}"))?,
        }),
        None if holder.is_none()
            && d.get("lease_epoch").and_then(Value::as_u64).unwrap_or(0) == 0 =>
        {
            None
        }
        None => derived.clone(),
    };
    let session = match d.get("lease_session") {
        Some(Value::Null) => None,
        Some(x) => Some(LeaseSession {
            session_id: parse(text(x, "session_id")?)?,
            epoch: uint(x, "epoch")?,
        }),
        None => match latest {
            Some(s) if domain.is_some() && domain == derived => Some(LeaseSession {
                session_id: parse(text(s, "session_id")?)?,
                epoch: uint(s, "epoch")?,
            }),
            _ => None,
        },
    };
    Ok(DeliveryDomain {
        domain,
        session,
        stranded,
    })
}

/// `hard_end_ms` and `held_remaining_ms` of a fixture delivery (SPEC §14.15).
fn hold(d: &Value) -> Result<Option<Hold>, String> {
    let get = |key: &str| d.get(key).map(|_| uint(d, key)).transpose();
    match (get("hard_end_ms")?, get("held_remaining_ms")?) {
        (None, None) => Ok(None),
        (Some(end), remaining_ms) => Ok(Some(Hold {
            hard_end: WallMs(end),
            remaining_ms,
        })),
        (None, Some(_)) => Err("fixture: held_remaining_ms without hard_end_ms".into()),
    }
}

fn message_id(v: &Value) -> Result<MessageId, String> {
    Ok(MessageId {
        swarm: parse(text(v, "swarm_id")?)?,
        origin_node: parse(text(v, "origin_node")?)?,
        origin_seq: Seq::new(uint(v, "origin_seq")?).map_err(|_| "origin_seq")?,
    })
}

/// `fixture` with `over`'s top-level keys replacing its own (REPORT.md convention).
pub fn merge(fixture: &Value, over: Option<&Value>) -> Value {
    let mut out = fixture.clone();
    if let (Some(o), Some(over)) = (out.as_object_mut(), over.and_then(Value::as_object)) {
        for (k, v) in over {
            o.insert(k.clone(), v.clone());
        }
    }
    out
}

pub struct Harness<S: FixtureStore = MemoryStore> {
    pub service: Service<S>,
    pub clock: Arc<ManualClock>,
    pub faults: Arc<Failpoints>,
    pub swarm: SwarmId,
    pub node: NodeId,
    pub principals: BTreeMap<String, Caller>,
    next_id: u64,
    /// The log lines of the calls so far, until [`Self::take_notes`].
    notes: Vec<String>,
    _dir: Option<DirGuard>,
}

/// A kernel in the middle of its work, of which every case of a test gets its own copy. To bring
/// a kernel so far takes many commits, and each waits for the disk; a copy waits for none. A
/// copy goes on as the kernel itself would have: with its ledger, and with everything that it
/// keeps only in memory. What a case then does is written as always.
pub struct Prepared {
    ledger: Vec<u8>,
    memory: StoreMemory,
    // Only to keep the state of the service. The lock makes it usable from several threads.
    service: Mutex<Service<MemoryStore>>,
    clock: ManualClock,
    swarm: SwarmId,
    node: NodeId,
    principals: BTreeMap<String, Caller>,
    next_id: u64,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared").finish_non_exhaustive()
    }
}

impl Harness<SqliteStore> {
    /// Ends this kernel between two requests. No other connection may have the ledger open,
    /// and no failpoint may be armed: a copy has none.
    pub fn prepared(self) -> Result<Prepared, String> {
        let service = self.service.copy_over(
            MemoryStore::default(),
            self.clock.clone(),
            Arc::new(FixedRandom(0)),
            Arc::new(Failpoints::new()),
        );
        let (ledger, memory) = backend::closed(self.service.into_store())?;
        Ok(Prepared {
            ledger,
            memory,
            service: Mutex::new(service),
            clock: self.clock.copy(),
            swarm: self.swarm,
            node: self.node,
            principals: self.principals,
            next_id: self.next_id,
        })
    }
}

impl Prepared {
    pub fn copy(&self) -> Result<Harness<SqliteStore>, String> {
        let dir = DirGuard(backend::temp_store_dir()?);
        backend::write_ledger(&dir.0, &self.ledger)?;
        let faults = Arc::new(Failpoints::new());
        let store = SqliteStore::open_as(&dir.0, faults.clone(), self.memory.clone())
            .map_err(|e| e.to_string())?;
        let clock = Arc::new(self.clock.copy());
        let service = self.service.lock().map_err(|e| e.to_string())?.copy_over(
            store,
            clock.clone(),
            Arc::new(SeededRandom::new(next_seed())),
            faults.clone(),
        );
        Ok(Harness {
            service,
            clock,
            faults,
            swarm: self.swarm,
            node: self.node,
            principals: self.principals.clone(),
            next_id: self.next_id,
            notes: Vec::new(),
            _dir: Some(dir),
        })
    }
}

impl<S: FixtureStore> std::fmt::Debug for Harness<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Harness").finish_non_exhaustive()
    }
}

fn principal(label: &str, p: &Value) -> Result<Caller, String> {
    let scopes: Vec<SwarmId> = list(p, "scopes")
        .iter()
        .map(|s| {
            s.as_str()
                .ok_or("scope")
                .map_err(str::to_owned)
                .and_then(parse)
        })
        .collect::<Result<_, _>>()?;
    let has = |name: &str| {
        list(p, "capabilities")
            .iter()
            .any(|c| c.as_str() == Some(name))
    };
    let idempotent = has("idempotent_deliver");
    let caller = match text(p, "kind")? {
        "operator" => Ok(
            Caller::operator(parse::<OperatorId>(text(p, "id")?)?, scopes)
                .with_availability(has("availability")),
        ),
        "driver" => Ok(
            Caller::driver(parse::<DriverId>(text(p, "id")?)?, scopes, idempotent)
                .with_lifecycle(has("lifecycle"), has("idempotent_lifecycle"))
                .with_availability(has("availability")),
        ),
        "observer" => Ok(Caller::observer(
            parse::<ObserverId>(text(p, "id")?)?,
            scopes,
        )),
        other => Err(format!("principal {label}: unknown kind `{other}`")),
    }?;
    Ok(caller.with_extension(has("ext.paseo")))
}

impl<S: FixtureStore> Harness<S> {
    /// Builds the service from `fixture`. `dispatching` deliveries are live leases
    /// issued at `clock.monotonic_ms` (TTL applies); with `attached: true` the kernel has
    /// the Swarms, and each driver is attached to its own on a connection of its own, before
    /// its leases were issued; with `restarted: true` the kernel
    /// started again since then, and its timers have not run yet. Occupancy is reported through
    /// `driver.occupancy` by the driver that bound each session.
    pub fn from_fixture(fixture: &Value) -> Result<Self, String> {
        Self::from_fixture_with(fixture, |_| {})
    }

    pub fn from_fixture_with(
        fixture: &Value,
        adjust: impl FnOnce(&mut Config),
    ) -> Result<Self, String> {
        let mut h = Self::without_grants(fixture, adjust)?;
        h.seed_grants(fixture)?;
        Ok(h)
    }

    /// [`Self::from_fixture_with`] for a caller that seeds more before
    /// [`Self::seed_grants`]: a grant is bound to what the ledger has.
    pub(crate) fn without_grants(
        fixture: &Value,
        adjust: impl FnOnce(&mut Config),
    ) -> Result<Self, String> {
        let faults = Arc::new(Failpoints::new());
        let store = S::create(faults.clone())?;
        let dir = store.temp_dir().map(DirGuard);
        Self::build(fixture, adjust, store, faults, dir)
    }

    /// Builds the service from `fixture` on an already opened `store` whose fault
    /// injector is `faults`; `dir` is removed when the harness is dropped.
    pub fn from_fixture_in(
        fixture: &Value,
        adjust: impl FnOnce(&mut Config),
        store: S,
        faults: Arc<Failpoints>,
        dir: Option<DirGuard>,
    ) -> Result<Self, String> {
        let mut h = Self::build(fixture, adjust, store, faults, dir)?;
        h.seed_grants(fixture)?;
        Ok(h)
    }

    fn build(
        fixture: &Value,
        adjust: impl FnOnce(&mut Config),
        mut store: S,
        faults: Arc<Failpoints>,
        dir: Option<DirGuard>,
    ) -> Result<Self, String> {
        let swarm: SwarmId = parse(SWARM)?;
        let node: NodeId = parse(NODE)?;
        // As every kernel does before it takes its first Swarm.
        PrincipalStore::node_id(&mut store, node).map_err(|e| format!("node identity: {e}"))?;
        let clock_fx = fixture.get("clock").cloned().unwrap_or(json!({}));
        let now = clock_fx
            .get("now_utc_ms")
            .and_then(Value::as_u64)
            .unwrap_or(1_700_000_000_000);
        let clock = Arc::new(ManualClock::new(WallMs(now)));
        clock.advance_monotonic(
            clock_fx
                .get("monotonic_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );

        let mut principals: BTreeMap<String, Caller> = BTreeMap::new();
        if let Some(map) = fixture.get("principals").and_then(Value::as_object) {
            for (label, p) in map {
                principals.insert(label.clone(), principal(label, p)?);
            }
        }

        // Swarms: the fixture swarm and every swarm a principal is scoped to.
        let mut swarms: Vec<SwarmId> = vec![swarm];
        for c in principals.values() {
            swarms.extend(c.scopes.iter().copied());
        }
        swarms.sort();
        swarms.dedup();
        for (i, s) in swarms.iter().enumerate() {
            store.seed_swarm(SwarmRecord {
                swarm_id: *s,
                project_id: ProjectId::from_u128(u128::try_from(i).unwrap_or(0).saturating_add(1)),
                locator: format!("fixture-locator-{i}"),
                team_id: parse("fixture-team")?,
            })?;
        }

        // Every operator lives in the store, as an authenticated one always does:
        // `paseo.swarm.register` refuses one without a row (SPEC §12.2). Observers do too (a
        // window binds one, SPEC §13.3), created under their operator, and so does a
        // driver that names its `operator` (a switch Driver, SPEC §14.9); the others
        // follow below. Each gets a placeholder token hash.
        for c in principals.values() {
            if let PrincipalRef::Operator(op) = c.principal {
                ensure_operator(&mut store, op, now)?;
            }
        }
        if let Some(map) = fixture.get("principals").and_then(Value::as_object) {
            for p in map.values().filter(|p| {
                p.get("kind") == Some(&json!("observer"))
                    || (p.get("kind") == Some(&json!("driver")) && p.get("operator").is_some())
            }) {
                let op: OperatorId = parse(text(p, "operator")?)?;
                ensure_operator(&mut store, op, now)?;
                let id = if p.get("kind") == Some(&json!("driver")) {
                    PrincipalRef::Driver(parse(text(p, "id")?)?)
                } else {
                    PrincipalRef::Observer(parse(text(p, "id")?)?)
                };
                let hash = sha_placeholder(&id);
                PrincipalStore::create_principal(&mut store, id, Some(op), hash, WallMs(now))
                    .map_err(|e| format!("fixture principal: {e}"))?;
            }
        }

        let mut config = Config::new(node);
        if let Some(c) = fixture.get("config") {
            let cap = |k: &str, d: u32| -> u32 {
                c.get(k)
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(d)
            };
            config.queue.per_sender = cap("per_sender", config.queue.per_sender);
            config.queue.per_recipient = cap("per_recipient", config.queue.per_recipient);
            config.queue.per_swarm = cap("per_swarm", config.queue.per_swarm);
            config.queue.per_kernel = cap("per_kernel", config.queue.per_kernel);
            // P3-11b: the capability.check budget (same names as config.json).
            config.capability_check.burst =
                cap("capability_check_burst", config.capability_check.burst);
            config.capability_check.per_minute = cap(
                "capability_check_per_minute",
                config.capability_check.per_minute,
            );
            let ms = |k: &str, d: u64| c.get(k).and_then(Value::as_u64).unwrap_or(d);
            config.busy_retry_after_ms = ms("retry_after_ms", config.busy_retry_after_ms);
            config.lease_ttl_ms = ms("lease_ttl_ms", config.lease_ttl_ms);
            if let Some(m) = c.get("max_frame").and_then(Value::as_u64) {
                config.max_frame = usize::try_from(m).map_err(|_| "max_frame")?;
            }
            if let Some(days) = c.get("window_days").and_then(Value::as_u64) {
                config.idempotency_window_ms = days.saturating_mul(86_400_000);
            }
        }
        config.kernel_instance = match fixture.get("config").and_then(|c| c.get("kernel_instance"))
        {
            None => Some(parse(INSTANCE)?),
            Some(Value::Null) => None,
            Some(v) => Some(parse(v.as_str().ok_or("config.kernel_instance")?)?),
        };
        adjust(&mut config);
        seed_passphrases(&mut store, fixture, &principals, now)?;
        store_callers(&mut store, &principals)?;
        // A stored principal holds its fixture scopes in the store too, as after
        // `paseo.swarm.register`: the offline CLI (SPEC §12.5) sees only stored scopes. As in a
        // real ledger (SPEC §12.2) one operator has each Swarm, the one with a driver or an
        // observer there before others, and an operator has the Swarms of both.
        let mut holders: BTreeMap<SwarmId, PrincipalRef> = BTreeMap::new();
        let mut children = Vec::new();
        for c in principals.values() {
            let stored = PrincipalStore::principal(&store, &c.principal);
            let stored = stored.map_err(|e| format!("fixture principal: {e}"))?;
            if let Some(op) = stored.and_then(|p| p.operator) {
                children.push((PrincipalRef::Operator(op), c));
            }
        }
        for (op, c) in &children {
            for s in &c.scopes {
                holders.entry(*s).or_insert(*op);
            }
        }
        for c in principals.values() {
            if let PrincipalRef::Operator(_) = c.principal {
                for s in &c.scopes {
                    holders.entry(*s).or_insert(c.principal);
                }
            }
        }
        for (s, op) in &holders {
            store.seed_scope(*op, *s)?;
        }
        for (op, c) in children {
            for s in c.scopes.iter().filter(|s| holders.get(s) == Some(&op)) {
                store.seed_scope(c.principal, *s)?;
            }
        }

        if let Some(policy) = fixture.get("policy").filter(|p| !p.is_null()) {
            let revision = fixture
                .get("policy_revision")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let wire: PolicyWire = serde_json::from_value(policy.clone())
                .map_err(|e| format!("fixture policy: {e}"))?;
            wire.to_core().map_err(|e| format!("fixture policy: {e}"))?;
            let digest = wire.digest().map_err(|e| e.to_string())?;
            let canonical =
                serde_json::to_vec(&serde_json::to_value(&wire).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            store.seed_policy(PolicyRecord {
                swarm,
                revision,
                digest: digest.as_str().to_owned(),
                policy_digest: digest.as_str().to_owned(),
                policy: canonical,
                committed_at: WallMs(now),
            })?;
        }

        for op in list(fixture, "operations") {
            let method = Method::parse(text(op, "method")?).ok_or("fixture operation method")?;
            let by = principals
                .values()
                .find(|c| method.allowed(c.role()))
                .ok_or("fixture operation: no principal may call the method")?;
            let params = field(op, "params")?
                .as_object()
                .cloned()
                .ok_or("fixture operation params")?;
            let request_digest =
                swarm_kernel_proto::canonical::request_digest_bytes(method.as_str(), &params).ok();
            let typed =
                envelope::parse_params_as(by.role(), method, params).map_err(|e| e.to_string())?;
            let digest = operation_digest(&typed).ok_or("method takes no operation_id")?;
            store.seed_operation(OperationRecord {
                key: OperationKey {
                    principal: by.principal,
                    method: method.as_str(),
                    operation_id: parse(text(op, "operation_id")?)?,
                },
                params_digest: digest,
                // `pre_v6: true` models an operation committed before store v6.
                request_digest: if op.get("pre_v6").and_then(Value::as_bool) == Some(true) {
                    None
                } else {
                    request_digest
                },
                result: serde_json::to_vec(field(op, "result")?).map_err(|e| e.to_string())?,
                at: WallMs(now),
                auth: None,
            })?;
        }

        let mut session_driver: BTreeMap<String, DriverId> = BTreeMap::new();
        for s in list(fixture, "sessions") {
            let driver: DriverId = parse(text(s, "driver_id")?)?;
            let member = text(s, "member_id")?;
            session_driver.insert(member.to_owned(), driver);
            store.seed_session(SessionRecord {
                session_id: parse(text(s, "session_id")?)?,
                swarm: match s.get("swarm_id") {
                    Some(id) => parse(id.as_str().ok_or("session swarm_id")?)?,
                    None => swarm,
                },
                member: parse(member)?,
                epoch: Epoch::new(uint(s, "epoch")?).map_err(|_| "epoch")?,
                owner: SessionOwner::Driver(driver),
                // A `(kind, handle)` is one current session's binding per owner (SPEC
                // §15.4): by default each member gets its own handle.
                binding: match s.get("binding") {
                    Some(b) => serde_json::to_vec(b).map_err(|e| e.to_string())?,
                    None => format!(r#"{{"kind":"paseo","handle":"fixture-agent-{member}"}}"#)
                        .into_bytes(),
                },
                suspended: None,
                // `end_reason`: the session has ended.
                ended: match s.get("end_reason").and_then(Value::as_str) {
                    Some(r) => Some(swarm_kernel_core::traits::SessionEnded {
                        at: WallMs(now),
                        reason: swarm_kernel_core::binding::SessionEndReason::parse(r)
                            .ok_or("session end_reason")?,
                    }),
                    None => None,
                },
            })?;
        }

        let attached = fixture.get("attached") == Some(&json!(true));
        let restarted = fixture.get("restarted") == Some(&json!(true));
        if attached {
            for s in &swarms {
                store.seed_authority(crate::vectors_authority::record(
                    *s,
                    &json!({"authority": "kernel", "mode_revision": 1}),
                )?)?;
            }
        } else {
            seed_messages(
                &mut store,
                fixture,
                &principals,
                &session_driver,
                &BTreeMap::new(),
            )?;
        }

        let service = Service::to_serve(
            store,
            clock.clone(),
            Arc::new(SeededRandom::new(next_seed())),
            faults.clone(),
            config,
        )
        .map_err(|e| format!("service start: {e}"))?;
        let mut service = service;
        if attached {
            let epochs = attach_drivers(&mut service, &mut principals, "fixture-attach")?;
            let store = service.store_mut();
            seed_messages(store, fixture, &principals, &session_driver, &epochs)?;
        }
        // Fixture `dispatching` deliveries are live leases issued at the fixture clock;
        // only `restarted: true` models a restart (REPORT.md).
        if !restarted {
            let issued = clock_fx
                .get("monotonic_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            service.adopt_leases(swarm_kernel_core::traits::MonoMs(issued));
        }
        let mut h = Self {
            service,
            clock,
            faults,
            swarm,
            node,
            principals,
            next_id: 1,
            notes: Vec::new(),
            _dir: dir,
        };
        // Occupancy, reported by the driver that bound each session.
        for o in list(fixture, "occupancy") {
            let id: SessionId = parse(text(o, "session_id")?)?;
            let s = swarm_kernel_core::traits::ControlStore::session(h.service.store(), &id)
                .map_err(|e| e.to_string())?
                .ok_or("fixture occupancy: unknown session")?;
            let caller = h
                .principals
                .values()
                .find(|c| c.driver_id().is_some() && c.driver_id() == s.owner.driver())
                .cloned()
                .ok_or("fixture occupancy: no driver")?;
            let params = json!({"sessions": [{"session": {"session_id": id.to_string(),
                "epoch": s.epoch.get()}, "state": field(o, "state")?}]});
            let r = h.call(&caller, "driver.occupancy", &params);
            r.ok().ok_or("fixture occupancy was refused")?;
        }
        if restarted { h.restart() } else { Ok(h) }
    }

    /// The principal labelled `label`.
    pub fn caller(&self, label: &str) -> Result<Caller, String> {
        self.principals
            .get(label)
            .cloned()
            .ok_or_else(|| format!("unknown principal `{label}`"))
    }

    /// The first principal whose kind is `role` (`operator` or `driver`).
    pub fn by_role(&self, role: &str) -> Result<Caller, String> {
        let want = match role {
            "operator" => swarm_kernel_proto::handshake::ClientRole::Operator,
            "driver" => swarm_kernel_proto::handshake::ClientRole::Driver,
            other => return Err(format!("unknown role `{other}`")),
        };
        // Prefer conventional labels so `driver_a`/`driver_A` win over others.
        let mut found: Vec<(&String, &Caller)> = self
            .principals
            .iter()
            .filter(|(_, c)| c.role() == want)
            .collect();
        found.sort_by_key(|(l, _)| l.to_lowercase());
        found
            .first()
            .map(|(_, c)| (*c).clone())
            .ok_or_else(|| format!("no {role} principal"))
    }

    /// The driver that bound `member`'s current session.
    pub fn driver_of(&self, member: &str) -> Result<Caller, String> {
        let s = swarm_kernel_core::traits::ControlStore::current_session(
            self.service.store(),
            &self.swarm,
            &parse(member)?,
        )
        .map_err(|e| e.to_string())?
        .ok_or(format!("{member} has no session"))?;
        self.principals
            .values()
            .find(|c| c.driver_id().is_some() && c.driver_id() == s.owner.driver())
            .cloned()
            .ok_or_else(|| format!("no principal bound {member}"))
    }

    /// The session reference JSON of `member`'s current session.
    pub fn session_of(&self, member: &str) -> Result<Value, String> {
        let s = swarm_kernel_core::traits::ControlStore::current_session(
            self.service.store(),
            &self.swarm,
            &parse(member)?,
        )
        .map_err(|e| e.to_string())?
        .ok_or(format!("{member} has no session"))?;
        Ok(json!({"session_id": s.session_id.to_string(), "epoch": s.epoch.get()}))
    }

    /// Simulates (or ends) an integrity failure of the store.
    pub fn set_corrupt(&mut self, on: bool) {
        let faults = self.faults.clone();
        self.service.store_mut().set_corrupt(&faults, on);
    }

    /// Removes `member`'s sessions from the store (an unbound member).
    pub fn unbind(&mut self, member: &str) -> Result<(), String> {
        let (swarm, member) = (self.swarm, parse(member)?);
        self.service
            .store_mut()
            .remove_member_sessions(&swarm, &member)
    }

    // ------------------------------------------------------------ requests

    /// Sends `method` with `params` as `caller` through a [`Connection`] of its own.
    pub fn call(&mut self, caller: &Caller, method: &str, params: &Value) -> Response {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let payload = json!({"id": id, "method": method, "params": params}).to_string();
        self.send(caller, payload.as_bytes())
    }

    /// What the log would say of the calls since the last time.
    pub fn take_notes(&mut self) -> Vec<String> {
        self.notes.append(&mut self.service.take_notes());
        std::mem::take(&mut self.notes)
    }

    /// Sends a raw payload as `caller` on a fresh authenticated connection.
    pub fn send(&mut self, caller: &Caller, payload: &[u8]) -> Response {
        self.send_on(caller, Connection::authenticated(caller.clone()), payload)
    }

    fn send_on(&mut self, caller: &Caller, mut conn: Connection, payload: &[u8]) -> Response {
        let response = match conn.on_payload(payload, &SeededRandom::new(1), &NoTokens) {
            Step::Execute { id, method, params } => {
                let gated = matches!(caller.principal, PrincipalRef::Operator(_))
                    && gate_kind(method.as_str()) == Some(GateKind::Operation)
                    // The events of another connection are not those of this call.
                    && !self.faults.hooked();
                let before = gated.then(|| self.service.store().audit_details().len());
                let mark = self.audit_mark();
                let giving = mark.and_then(|_| known_ends::before(self.service.store()));
                let reply = self.service.handle(caller, method, params);
                known_ends::check(self.service.store(), method.as_str(), giving);
                if let Some(mark) = mark {
                    self.says_who(&caller.principal.to_string(), method.as_str(), mark);
                }
                let raw = conn.complete(id, &reply).unwrap_or_default();
                self.notes.extend(reply.notes);
                let response = decode_response(raw, reply.events, false);
                if let (Some(before), Some(result)) = (before, response.ok()) {
                    let found = method.as_str() == "paseo.swarm.register"
                        && result.get("created") == Some(&Value::Bool(false));
                    self.says_how_authorized(method, before, found);
                }
                response
            }
            Step::Respond { reply, close } => {
                decode_response(reply.unwrap_or_default(), Vec::new(), close)
            }
            Step::Authenticated { reply, .. } => decode_response(reply, Vec::new(), false),
        };
        crate::schema::hold(caller, payload, &response.raw, &response.events);
        response
    }

    /// Every test that makes a gated operation looks in the audit events that it wrote for how
    /// it was authorized, with the grant that it used (SPEC §12.4 "Recording"). The answer to
    /// a repeated call writes none and uses no grant. A registration that `found` its Swarm
    /// uses one and changes nothing, so only the event of the grant tells of it.
    fn says_how_authorized(&self, method: Method, before: usize, found: bool) {
        let all = self.service.store().audit_details();
        let (used, own): (Vec<_>, Vec<_>) = all
            .iter()
            .skip(before)
            .partition(|(kind, _)| kind == "operator.grant.consumed");
        let grant = used.first().and_then(|(_, d)| d.split(' ').nth(1));
        let want = grant.map_or_else(
            || " auth_method token grant -".to_owned(),
            |g| format!(" auth_method token+passphrase grant {g}"),
        );
        assert!(
            (own.is_empty() && (found || used.is_empty()))
                || own.iter().any(|(_, d)| d.contains(&want)),
            "no audit event of {} has{want}: {own:?}",
            method.as_str()
        );
    }

    /// Where the events of the next call begin, for [`Self::says_who`]. `None` while a hook
    /// can add those of another connection.
    pub(crate) fn audit_mark(&self) -> Option<i64> {
        (!self.faults.hooked()).then(|| self.service.store().audit_mark())
    }

    /// Every event after `mark` names `caller`, who made the call, or the kernel when it
    /// tells of a time that ran out or a lease that lapsed (SPEC §8 "Audit").
    pub(crate) fn says_who(&self, caller: &str, call: &str, mark: i64) {
        for (kind, actor, detail) in self.service.store().audit_after(mark) {
            let kernels = is_the_kernels(&kind, &detail);
            assert!(
                kernels.is_some(),
                "{kind} with {detail:?}, by {call}, is not in AUDIT_KINDS"
            );
            let want = if kernels == Some(true) {
                "kernel"
            } else {
                caller
            };
            assert_eq!(actor, want, "the actor of {kind}, written by {call}");
            formed(&kind, &detail);
        }
    }

    pub fn tick(&mut self) -> Result<Vec<Event>, String> {
        let mark = self.audit_mark();
        let giving = mark.and_then(|_| known_ends::before(self.service.store()));
        let events = self.service.tick().map_err(|e| e.to_string());
        known_ends::check(self.service.store(), "the timer", giving);
        if let Some(mark) = mark {
            self.says_who("kernel", "the timer", mark);
        }
        events
    }

    pub fn status(&self, id: &DeliveryId) -> Option<DeliveryStatus> {
        self.service.delivery_status(id).ok().flatten()
    }

    pub fn record(&self, id: &DeliveryId) -> Option<DeliveryRecord> {
        swarm_kernel_core::traits::OutboxStore::delivery(self.service.store(), id)
            .ok()
            .flatten()
    }

    /// The kernel has the Swarm from here on, until [`Self::to_host`] takes what this answers.
    ///
    /// So a test makes the messages, leases and sessions of a `native` Swarm. No kernel
    /// writes them there (SPEC §14.2): what the tests show with them holds beside a
    /// ledger that somebody changed.
    pub fn to_kernel(&mut self) -> Result<AuthorityRecord, String> {
        let kernel = json!({"authority": "kernel", "mode_revision": 1});
        let kernel = crate::vectors_authority::record(self.swarm, &kernel)?;
        let native = self.authority()?;
        let mut now = native.clone();
        (now.authority, now.ext) = (kernel.authority, kernel.ext);
        self.service.store_mut().seed_authority(now)?;
        Ok(native)
    }

    /// The host has the Swarm again, after a switch and a hand-back that settled and ended
    /// nothing. Such a ledger is what a repair leaves of rows that a hand-back passed over
    /// (SPEC §14.9). The numbers of the attachments stay as far as they came.
    pub fn to_host(&mut self, mut native: AuthorityRecord) -> Result<(), String> {
        let now = self.authority()?;
        native.driver_epoch = now.driver_epoch;
        native.worker_generation = now.worker_generation;
        native.ext.mode_revision = now.ext.mode_revision.saturating_add(1);
        self.service.store_mut().seed_authority(native)
    }

    fn authority(&self) -> Result<AuthorityRecord, String> {
        let store = self.service.store();
        let record = swarm_kernel_core::traits::AuthorityStore::authority(store, &self.swarm);
        record
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "no authority".into())
    }

    /// Attaches every driver again, as a driver does after a restart of the kernel. That
    /// lapses what was leased before.
    pub fn attach(&mut self) -> Result<(), String> {
        self.next_id = self.next_id.saturating_add(1);
        let op = format!("attach-{}", self.next_id);
        attach_drivers(&mut self.service, &mut self.principals, &op).map(drop)
    }

    /// Restarts the service over the same store and clock: volatile state is lost, and
    /// every lease with its attachment, at the latest with the next [`Self::tick`].
    pub fn restart(self) -> Result<Self, String> {
        self.restart_with(|_| {})
    }

    /// Restarts with a changed configuration (for example a lower `max_frame`).
    pub fn restart_with(self, adjust: impl FnOnce(&mut Config)) -> Result<Self, String> {
        let Self {
            service,
            clock,
            faults,
            swarm,
            node,
            principals,
            next_id,
            notes,
            _dir,
        } = self;
        let mut config = *service.config();
        // A restart is a new kernel instance: grants of earlier ones are purged at
        // start (SPEC §12.4), as `serve` does.
        config.kernel_instance = config.kernel_instance.map(|i| {
            swarm_kernel_core::ids::KernelInstanceId::from_u128(i.as_u128().wrapping_add(1))
        });
        adjust(&mut config);
        let mut store = service.into_store().reopen(faults.clone())?;
        if let Some(instance) = config.kernel_instance {
            OperatorStore::purge_grants(
                &mut store,
                instance,
                swarm_kernel_core::traits::Clock::wall(clock.as_ref()),
            )
            .map_err(|e| format!("purge grants: {e}"))?;
        }
        let mut service = Service::to_serve(
            store,
            clock.clone(),
            Arc::new(SeededRandom::new(next_seed())),
            faults.clone(),
            config,
        )
        .map_err(|e| format!("service restart: {e}"))?;
        // As the transport does before it reads the first frame.
        service.start().map_err(|e| format!("service start: {e}"))?;
        Ok(Self {
            service,
            clock,
            faults,
            swarm,
            node,
            principals,
            next_id,
            notes,
            _dir,
        })
    }

    /// Seeds `fixture.grants` (SPEC §12.4 rows, any of them unusable on purpose):
    /// `{grant_id?, operator, kind, method, swarm_id?, operation_id?, request?:
    /// {method, params} | request_digest?, issued_at_ms?, expires_at_ms?,
    /// consumed_at_ms?, node_id?, kernel_instance_id?}`. Defaults: issued now, expiring
    /// 300 s later, on the fixture node and instance, bound to what the ledger has;
    /// `grant_id` `grt_` + 64 hex of byte `index + 1`.
    pub(crate) fn seed_grants(&mut self, fixture: &Value) -> Result<(), String> {
        let now = swarm_kernel_core::traits::Clock::wall(&*self.clock).0;
        let mut seeded = Vec::new();
        for (i, g) in list(fixture, "grants").iter().enumerate() {
            let grant_id = match g.get("grant_id").and_then(Value::as_str) {
                Some(t) => GrantId::parse(t).ok_or("fixture grant_id")?,
                None => GrantId::from_bytes(
                    [u8::try_from(i.saturating_add(1)).map_err(|_| "too many grants")?; 32],
                ),
            };
            let kind = GrantKind::parse(text(g, "kind")?).ok_or("fixture grant kind")?;
            let request_digest = match (g.get("request"), g.get("request_digest")) {
                (Some(r), None) => {
                    let method = text(r, "method")?;
                    let params = field(r, "params")?
                        .as_object()
                        .ok_or("fixture grant request params")?;
                    Some(
                        swarm_kernel_proto::canonical::request_digest_bytes(method, params)
                            .map_err(|e| format!("fixture grant request: {e:?}"))?,
                    )
                }
                (None, Some(d)) => {
                    let hex = d
                        .as_str()
                        .and_then(|t| t.strip_prefix("sha256:"))
                        .ok_or("fixture request_digest")?;
                    let id =
                        GrantId::parse(&format!("grt_{hex}")).ok_or("fixture request_digest")?;
                    Some(*id.as_bytes())
                }
                (None, None) => None,
                (Some(_), Some(_)) => return Err("fixture grant: request or request_digest".into()),
            };
            let facts_digest = (kind == GrantKind::Operation).then(|| match g.get("request") {
                Some(r) => {
                    self.facts_digest(r["method"].as_str().unwrap_or_default(), &r["params"])
                }
                None => self.facts_digest(g["method"].as_str().unwrap_or_default(), &Value::Null),
            });
            let issued = g.get("issued_at_ms").and_then(Value::as_u64).unwrap_or(now);
            seeded.push(Grant {
                grant_id,
                principal: operator(&self.principals, text(g, "operator")?)?,
                node: match g.get("node_id").and_then(Value::as_str) {
                    Some(n) => parse(n)?,
                    None => self.node,
                },
                instance: match g.get("kernel_instance_id").and_then(Value::as_str) {
                    Some(n) => parse(n)?,
                    None => parse(INSTANCE)?,
                },
                kind,
                method: text(g, "method")?.to_owned(),
                swarm: g
                    .get("swarm_id")
                    .and_then(Value::as_str)
                    .map(parse)
                    .transpose()?,
                operation_id: g
                    .get("operation_id")
                    .and_then(Value::as_str)
                    .map(parse)
                    .transpose()?,
                request_digest,
                facts_digest,
                issued_at: WallMs(issued),
                expires_at: WallMs(
                    g.get("expires_at_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(issued.saturating_add(300_000)),
                ),
                consumed_at: g.get("consumed_at_ms").and_then(Value::as_u64).map(WallMs),
            });
        }
        for g in seeded {
            self.service.store_mut().seed_grant(&g)?;
        }
        Ok(())
    }

    /// Approves `method` with `params` for the operator `label` now, as `operator approve`
    /// does.
    pub fn approve(&mut self, label: &str, method: &str, params: &Value) -> Result<(), String> {
        let nth = self.service.store().all_grants()?.len();
        // A restart gives the kernel another instance ID.
        let instance = self.service.config().kernel_instance;
        let instance = instance.ok_or("no kernel instance")?.to_string();
        let grant = json!({"kernel_instance_id": instance, "grant_id": format!("grt_{:0>64x}", nth.saturating_add(0xA00)),
            "operator": label, "kind": "operation", "method": method,
            "swarm_id": params.get("swarm_id"), "operation_id": params.get("operation_id").or_else(|| params.get("consumer_operation_id")),
            "request": {"method": method, "params": params}});
        self.seed_grants(&json!({"grants": [grant]}))
    }

    /// Stores the `intents` of `fixture` now, as an operation of the kernel would.
    pub fn seed_intents(&mut self, fixture: &Value) -> Result<(), String> {
        crate::vectors_lifecycle::seed(self, fixture)
    }

    /// What the grant of a request is bound to in the ledger now (SPEC §12.4), as
    /// `operator approve` stores it.
    pub fn facts_digest(&self, method: &str, params: &Value) -> [u8; 32] {
        facts_digest(&self.service, method, params)
    }

    pub fn principal_ref(&self, label: &str) -> Result<PrincipalRef, String> {
        Ok(self.caller(label)?.principal)
    }
}

fn decode_response(raw: Vec<u8>, events: Vec<Event>, closed: bool) -> Response {
    let result = match envelope::decode(&raw) {
        Ok(Envelope::Response { result, .. }) => Ok(result),
        Ok(Envelope::Error { error, .. }) => Err(error),
        _ => Err(ErrorWire::from_error(
            &swarm_kernel_core::KernelError::Protocol("no response was written"),
        )),
    };
    Response {
        raw,
        result,
        events,
        closed,
    }
}

/// `(Swarm, driver)` to the number of the attachment.
type Attached = BTreeMap<(SwarmId, DriverId), u64>;

/// Attaches every driver of a fixture to its Swarms, on a connection of its own.
fn attach_drivers<S: FixtureStore>(
    service: &mut Service<S>,
    principals: &mut BTreeMap<String, Caller>,
    op: &str,
) -> Result<Attached, String> {
    let mut out = Attached::new();
    let drivers = principals.values_mut().filter(|c| c.driver_id().is_some());
    for (n, c) in drivers.enumerate() {
        let n = u64::try_from(n).map_err(|e| e.to_string())?;
        *c = c.clone().on(ConnectionId(n.saturating_add(1_000_000)));
        let driver = c.driver_id().ok_or("fixture driver")?;
        for swarm in c.scopes.clone() {
            let params = json!({"swarm_id": swarm.to_string(), "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": op});
            let params = params.as_object().cloned().ok_or("params")?;
            let method = Method::DriverAttach;
            let params =
                envelope::parse_params_as(c.role(), method, params).map_err(|e| e.to_string())?;
            let r = service.handle(c, method, params).result;
            let r = r.map_err(|e| format!("fixture attach: {e}"))?;
            let r = serde_json::to_value(&r).map_err(|e| e.to_string())?;
            out.insert((swarm, driver), uint(&r, "driver_epoch")?);
        }
    }
    Ok(out)
}

/// Stores the `messages` of `fixture` with their `deliveries`.
fn seed_messages<S: FixtureStore>(
    store: &mut S,
    fixture: &Value,
    principals: &BTreeMap<String, Caller>,
    session_driver: &BTreeMap<String, DriverId>,
    epochs: &Attached,
) -> Result<(), String> {
    let deliveries: BTreeMap<MessageId, &Value> = list(fixture, "deliveries")
        .iter()
        .map(|d| Ok((message_id(field(d, "message_id")?)?, d)))
        .collect::<Result<_, String>>()?;
    let any_driver = principals.values().find_map(Caller::driver_id);
    // Local admission order is the `deliveries` array order (REPORT.md); messages
    // without a fixture delivery follow, in their own order.
    let delivery_rank: BTreeMap<MessageId, usize> = list(fixture, "deliveries")
        .iter()
        .enumerate()
        .map(|(i, d)| Ok((message_id(field(d, "message_id")?)?, i)))
        .collect::<Result<_, String>>()?;
    let mut messages: Vec<(usize, &Value)> = Vec::new();
    for m in list(fixture, "messages") {
        let id = message_id(field(m, "message_id")?)?;
        messages.push((delivery_rank.get(&id).copied().unwrap_or(usize::MAX), m));
    }
    messages.sort_by_key(|(rank, _)| *rank); // stable: ties keep message order
    for (_, m) in messages {
        let id = message_id(field(m, "message_id")?)?;
        let from = text(m, "from_member_id")?;
        let attested_by = session_driver
            .get(from)
            .copied()
            .or(any_driver)
            .ok_or("fixture: no driver to attest messages")?;
        let mut content = json!({
            "thread_id": field(m, "thread_id")?,
            "summary": field(m, "summary")?,
            "body": field(m, "body")?,
            "sender_auth": "driver",
            "attested_by": attested_by.to_string(),
        });
        if let Some(obj) = content.as_object_mut() {
            for k in ["thread_title", "reply_to", "tag"] {
                if let Some(v) = m.get(k).filter(|v| !v.is_null()) {
                    obj.insert(k.into(), v.clone());
                }
            }
        }
        let admitted_at = WallMs(uint(m, "admitted_at_utc_ms")?);
        // A message without a fixture delivery is delivered (terminal, so it
        // occupies no queue capacity).
        let record = match deliveries.get(&id) {
            Some(d) => {
                let open = d
                    .get("lease_open")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let holder = match d.get("lease_holder").and_then(Value::as_str) {
                    Some(label) => Some(
                        principals
                            .get(label)
                            .ok_or(format!("fixture: unknown lease_holder {label}"))?,
                    ),
                    // An open lease has a holder: the first driver when none is named.
                    None if open => principals.values().find(|c| c.driver_id().is_some()),
                    None => None,
                };
                let holder = match holder {
                    Some(c) => {
                        let driver = c.driver_id().ok_or("lease_holder is not a driver")?;
                        // With one driver, `attach_epoch` equals `driver_epoch`.
                        let given = |k: &str| d.get(k).and_then(Value::as_u64);
                        let now = epochs.get(&(id.swarm, driver)).copied();
                        let driver_epoch = given("driver_epoch").or(now).unwrap_or(1);
                        Some(DriverRef {
                            driver,
                            idempotent_deliver: c.idempotent_deliver,
                            driver_epoch,
                            attach_epoch: given("attach_epoch").unwrap_or(driver_epoch),
                        })
                    }
                    None => None,
                };
                let state = DeliveryState::parse(text(d, "state")?).ok_or("fixture state")?;
                DeliveryRecord {
                    delivery_id: parse(text(d, "delivery_id")?)?,
                    message_id: id,
                    sender: parse(from)?,
                    recipient: parse(text(m, "to_member_id")?)?,
                    status: DeliveryStatus::new(
                        state,
                        d.get("outcome_unknown")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    ),
                    withdrawn: false,
                    in_history: ["in_history", "exposed"]
                        .iter()
                        .any(|k| d.get(k).and_then(Value::as_bool).unwrap_or(false))
                        || state == DeliveryState::Consumed
                        || d.get("lease_epoch")
                            .and_then(Value::as_u64)
                            .is_some_and(|e| e > 0),
                    exposed: d.get("exposed").and_then(Value::as_bool).unwrap_or(false),
                    lease_epoch: d.get("lease_epoch").and_then(Value::as_u64).unwrap_or(0),
                    lease_open: open,
                    lease_holder: holder,
                    admission_order: 0, // assigned by seed_message
                    expires_at: WallMs(uint(d, "expires_at_utc_ms")?),
                    hold: hold(d)?,
                    domain: fixture_domain(
                        fixture,
                        d,
                        id.swarm,
                        text(m, "to_member_id")?,
                        holder.map(|h| h.driver),
                    )?,
                }
            }
            None => {
                let recipient = text(m, "to_member_id")?;
                let domain = fixture_domain(fixture, &json!({}), id.swarm, recipient, any_driver)?;
                DeliveryRecord {
                    delivery_id: DeliveryId::from_u128(
                        u128::from(id.origin_seq.get()).saturating_add(0xD_0000),
                    ),
                    message_id: id,
                    sender: parse(from)?,
                    recipient: parse(recipient)?,
                    status: DeliveryStatus::new(DeliveryState::HandedOff, false),
                    withdrawn: false,
                    in_history: true,
                    exposed: false,
                    lease_epoch: 1,
                    // An open lease has a holder and a domain.
                    lease_open: any_driver.is_some() && domain.domain.is_some(),
                    lease_holder: any_driver.map(|driver| DriverRef {
                        driver,
                        idempotent_deliver: false,
                        driver_epoch: epochs.get(&(id.swarm, driver)).copied().unwrap_or(1),
                        attach_epoch: epochs.get(&(id.swarm, driver)).copied().unwrap_or(1),
                    }),
                    admission_order: 0, // assigned by seed_message
                    expires_at: WallMs(admitted_at.0.saturating_add(1_800_000)),
                    hold: None,
                    domain,
                }
            }
        };
        let bytes = serde_json::to_vec(&content).map_err(|e| e.to_string())?;
        store.seed_message(record, admitted_at, bytes)?;
    }
    if deliveries.len() > list(fixture, "messages").len() {
        return Err("fixture: a delivery has no message".into());
    }
    Ok(())
}

/// Stores every fixture driver that names no operator: in a real ledger only a stored driver
/// ever attaches, and a start compares the two (SPEC §15.11). It belongs to the fixture
/// operator with its Swarms, otherwise to one of its own.
fn store_callers<S: FixtureStore>(
    store: &mut S,
    principals: &BTreeMap<String, Caller>,
) -> Result<(), String> {
    const NOBODY: OperatorId = OperatorId::from_u128(0x5afe);
    let operators = || {
        principals.values().filter_map(|c| match c.principal {
            PrincipalRef::Operator(op) => Some((op, &c.scopes)),
            _ => None,
        })
    };
    for driver in principals.values().filter(|c| c.driver_id().is_some()) {
        let stored = PrincipalStore::principal(store, &driver.principal);
        // A damaged row stays as the test left it.
        if !matches!(stored, Ok(None)) {
            continue;
        }
        let of = operators().find(|(_, scopes)| driver.scopes.is_subset(scopes));
        let operator = of.map_or(NOBODY, |(op, _)| op);
        ensure_operator(store, operator, 0)?;
        let id = driver.principal;
        let hash = sha_placeholder(&id);
        PrincipalStore::create_principal(store, id, Some(operator), hash, WallMs(0))
            .map_err(|e| format!("fixture driver: {e}"))?;
    }
    Ok(())
}

/// Writes the store row of a fixture operator unless it has one.
fn ensure_operator<S: FixtureStore>(store: &mut S, op: OperatorId, now: u64) -> Result<(), String> {
    let id = PrincipalRef::Operator(op);
    if PrincipalStore::principal(store, &id)
        .map_err(|e| e.to_string())?
        .is_none()
    {
        PrincipalStore::create_principal(store, id, None, sha_placeholder(&id), WallMs(now))
            .map_err(|e| format!("fixture operator: {e}"))?;
    }
    Ok(())
}

/// The operator principal `label` of the fixture, which is stored already.
fn operator(principals: &BTreeMap<String, Caller>, label: &str) -> Result<OperatorId, String> {
    match principals.get(label).map(|c| c.principal) {
        Some(PrincipalRef::Operator(op)) => Ok(op),
        _ => Err(format!("fixture: `{label}` is not an operator principal")),
    }
}

/// Seeds `fixture.passphrases`: labels of operators that have a passphrase.
fn seed_passphrases<S: FixtureStore>(
    store: &mut S,
    fixture: &Value,
    principals: &BTreeMap<String, Caller>,
    now: u64,
) -> Result<(), String> {
    for label in list(fixture, "passphrases") {
        let label = label.as_str().ok_or("fixture passphrases: labels")?;
        store.seed_passphrase(&passphrase_of(operator(principals, label)?, WallMs(now)))?;
    }
    Ok(())
}

/// A stored passphrase that no secret matches; the service only looks whether there is one.
fn passphrase_of(principal: OperatorId, at: WallMs) -> PassphraseRecord {
    PassphraseRecord {
        principal,
        phc: "$argon2id$v=19$m=131072,t=3,p=1$fixture$fixture".into(),
        recovery_phc: "$argon2id$v=19$m=131072,t=3,p=1$fixture$recovery".into(),
        format: swarm_kernel_core::operator::PASSPHRASE_FORMAT,
        set_at: at,
        changed_at: at,
    }
}

/// The approval of `operator` in a test that acts without a prompt: what comparing the right
/// passphrase gives. A live operator without a passphrase gets one first, because nobody can
/// approve anything without it. For any other one it is an approval that every act refuses.
pub fn approval<S: FixtureStore>(store: &mut S, operator: &OperatorId) -> Verified {
    let live = matches!(
        store.live_principal(&PrincipalRef::Operator(*operator)),
        Ok(Some(_))
    );
    if live && matches!(store.has_passphrase(operator), Ok(false)) {
        let record = passphrase_of(*operator, WallMs(0));
        // When that fails, the act is refused, and the test sees it.
        store.seed_passphrase(&record).ok();
    }
    let hash = store.passphrase(operator).ok().flatten().map(|r| r.phc);
    Verified {
        operator: *operator,
        secret: Secret::Passphrase,
        hash: StoredHash(hash.unwrap_or_default()),
    }
}

/// A start reads the event whatever somebody chose in it (`compared_events.rs`).
fn formed(kind: &str, detail: &str) {
    assert!(
        has_its_form(kind, detail),
        "{kind} with {detail:?} has none of its forms in COMPARED_EVENTS"
    );
}

/// [`OperatorStore::accept_sessions`] with the [`approval`] of `operator`.
pub fn accept_sessions<S: FixtureStore>(
    store: &mut S,
    operator: &OperatorId,
    epoch: u64,
    swarm: &SwarmId,
    seen: &[SeenSession],
    at: WallMs,
) -> Result<Acceptance, StoreError> {
    let by = approval(store, operator);
    let mark = store.audit_mark();
    let giving = known_ends::before(store);
    let done = store.accept_sessions(operator, epoch, by, swarm, seen, at);
    known_ends::check(store, "swarm sessions accept", giving);
    for (kind, _, detail) in store.audit_after(mark) {
        formed(&kind, &detail);
    }
    done
}

/// [`Service::offline_downgrade`] with the [`approval`] of its operator.
pub fn offline_downgrade<S: FixtureStore>(
    service: &mut Service<S>,
    request: &OfflineRequest,
    epoch: u64,
) -> Result<HandbackRecordOutput, KernelError> {
    let by = approval(service.store_mut(), &request.operator);
    let mark = service.store().audit_mark();
    let giving = known_ends::before(service.store());
    let done = service.offline_downgrade(request, epoch, by);
    known_ends::check(service.store(), "swarm downgrade", giving);
    for (kind, _, detail) in service.store().audit_after(mark) {
        formed(&kind, &detail);
    }
    done
}

/// [`Service::adopt`] with the [`approval`] of its operator.
pub fn adopt<S: FixtureStore>(
    service: &mut Service<S>,
    shown: &AdoptView,
) -> Result<AdoptRecord, KernelError> {
    let by = approval(service.store_mut(), &shown.operator);
    let giving = known_ends::before(service.store());
    let done = service.adopt(shown, by);
    known_ends::check(service.store(), "swarm adopt", giving);
    done
}

/// [`Harness::facts_digest`]. `operator approve` refuses a request that it cannot read or
/// that is about nothing; for these it is the digest of no facts. A method that nobody
/// knows gets one that fits nothing.
fn facts_digest<S: FixtureStore>(service: &Service<S>, method: &str, params: &Value) -> [u8; 32] {
    let Some(method) = Method::parse(method) else {
        return [0; 32];
    };
    let facts = params
        .as_object()
        .and_then(|p| envelope::parse_params(method, p.clone()).ok())
        .and_then(|p| service.approval_facts(&p).ok().flatten())
        .unwrap_or_default();
    facts.digest(method).unwrap_or_default()
}
