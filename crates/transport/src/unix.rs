//! The Unix domain socket transport and the service thread.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{MemberId, ObserverId, SwarmId, WindowId};
use swarm_kernel_core::lineage::TerminateScope;
use swarm_kernel_core::traits::PrincipalRef;
use swarm_kernel_proto::envelope::{self, Envelope, Method, Params, Runs};
use swarm_kernel_proto::ext_paseo::shadow::{
    ResultReason, ShadowSubmitResult, SubmitItemResult, SubmitStatus,
};
use swarm_kernel_proto::ext_paseo::{ExtMethod, ExtParams};
use swarm_kernel_proto::frame::{self, FrameDecoder, MAX_FRAME, PRE_AUTH_MAX_FRAME, READ_CHUNK};
use swarm_kernel_proto::preauth::{KernelHello, PreAuth};
use swarm_kernel_server::auth::PrincipalVerifier;
use swarm_kernel_server::caller::{Caller, ConnectionId};
use swarm_kernel_server::conn::{Connection, Step};
use swarm_kernel_server::pass::Next;
use swarm_kernel_server::{Event, Service, Store};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc as amsc, oneshot, watch};

use crate::places::{Acts, Ask, Places, Rules};
use crate::seats::{self, Rest, Seat, Swarms, Verdict};
use crate::turns::{Order, Payer, Place, Turns};
use crate::{Limits, Log};

/// What happened at shutdown.
#[derive(Debug)]
pub struct Report<S: Store> {
    /// Every request accepted before shutdown finished within the drain deadline.
    pub drained: bool,
    /// The service, returned so the caller can close the store.
    pub service: Service<S>,
}

/// Locks a mutex, recovering the data if a holder panicked (refuse nothing silently:
/// the sets guarded here stay consistent across a panic).
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

enum Out {
    Frame(Vec<u8>),
    Close,
}

/// State shared by one connection's tasks and the service thread.
struct Shared {
    authenticated: AtomicBool,
    /// Counted against the unauthenticated cap until authenticated or closed.
    counts_unauthenticated: AtomicBool,
    max_frame: AtomicU32,
    /// The kernel closes a connection without work only under this lock, and a request gets in
    /// only under it: so none is lost that got in.
    in_flight: Mutex<BTreeSet<u64>>,
    /// A part of a frame has arrived.
    partial: AtomicBool,
    /// An unauthenticated connection may have one request queued or executing.
    preauth_pending: AtomicBool,
    out: amsc::UnboundedSender<Out>,
    out_bytes: AtomicUsize,
    /// Set once, by whoever ends the connection: the reader then reads no further request,
    /// and the writer gets [`Limits::close_deadline`] for what is still queued.
    closing: watch::Sender<bool>,
    /// Set when authenticated as an observer: requests go to the shadow share of the
    /// queue (SPEC §13.7).
    observer: Mutex<Option<ObserverId>>,
}

/// Kernel-wide counters.
struct Global {
    /// The requests that wait or are parked, those of observers too.
    queued: AtomicUsize,
    /// Who may still add one, after the login.
    places: Mutex<Places>,
    shadow_frames: Mutex<VecDeque<ShadowFrame>>,
    unauthenticated: AtomicUsize,
    /// Bytes that wait for clients of closed connections.
    left: AtomicUsize,
    shutting_down: AtomicBool,
}

impl Global {
    fn release_unauthenticated(&self, shared: &Shared) {
        if shared.counts_unauthenticated.swap(false, Ordering::AcqRel) {
            self.unauthenticated.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// An observer request waiting for the service.
struct ShadowFrame {
    conn: u64,
    payload: Vec<u8>,
    id: Option<u64>,
}

enum ToService {
    /// A shadow frame was queued: wake the service if it is idle.
    Wake,
    /// The transport answered observations `dropped` / `queue_share` itself.
    QueueShareDrops {
        observer: ObserverId,
        window: WindowId,
        count: u64,
    },
    Open {
        conn: u64,
        shared: Arc<Shared>,
    },
    Frame {
        conn: u64,
        payload: Vec<u8>,
        id: Option<u64>,
    },
    /// A request with scheduling metadata from the reader's decode.
    Ordered {
        conn: u64,
        payload: Vec<u8>,
        id: u64,
        order: Order,
    },
    Closed {
        conn: u64,
    },
    Shutdown {
        deadline: Instant,
    },
}

/// For whom a driver passes on a message. The service checks it later.
fn acts(method: Method, params: &envelope::Object) -> Option<Acts> {
    if method != Method::MessageSend {
        return None;
    }
    let session = params.get("from")?.get("session_id")?;
    Some(Acts {
        swarm: params.get("swarm_id")?.as_str()?.parse().ok()?,
        session: session.as_str()?.parse().ok()?,
    })
}

/// Queues an encoded frame for a connection. An event that does not fit in the
/// outbound budget is dropped; anything else that does not fit closes the connection.
/// Returns whether the frame was queued. An event is best-effort (SPEC §9): one that
/// cannot be framed or does not fit is dropped and the connection stays open; a
/// response that cannot be framed or does not fit closes it.
fn send(shared: &Shared, payload: &[u8], is_event: bool, budget: usize) -> bool {
    let limit = shared.max_frame.load(Ordering::Acquire);
    if *shared.closing.borrow() {
        return false;
    }
    let Ok(bytes) = frame::encode_frame(payload, limit) else {
        if !is_event {
            close(shared);
        }
        return false;
    };
    let len = bytes.len();
    let used = shared.out_bytes.load(Ordering::Acquire);
    if used.saturating_add(len) > budget {
        if !is_event {
            close(shared);
        }
        return false;
    }
    shared.out_bytes.fetch_add(len, Ordering::AcqRel);
    shared.out.send(Out::Frame(bytes)).is_ok()
}

/// Ends the connection: what is queued may still go out, and nothing is added to it.
fn close(shared: &Shared) {
    if !shared.closing.send_replace(true) {
        let _ = shared.out.send(Out::Close);
    }
}

/// Waits until somebody has called [`close`].
async fn closing(shared: &Shared) {
    // The sender is in `shared`, so this cannot fail while anybody waits here.
    let _ = shared.closing.subscribe().wait_for(|c| *c).await;
}

/// The id of a request payload, if it is one.
fn request_id(payload: &[u8]) -> Option<u64> {
    match envelope::decode(payload) {
        Ok(Envelope::Request { id, .. }) => Some(id),
        Err(e) => e.id,
        _ => None,
    }
}

/// Whether it runs behind everything older of its principal (SPEC §8).
fn comes_behind(method: Method, params: envelope::Object) -> bool {
    match method.runs() {
        Runs::InItsTurn => false,
        Runs::BehindEarlier => true,
        Runs::AsItsParamsSay => {
            envelope::parse_params(method, params).is_ok_and(|p| p.come_behind(method))
        }
    }
}

fn request_order(method: Method, params: envelope::Object) -> Order {
    if method == Method::MemberTerminate {
        if matches!(
            envelope::parse_params(method, params),
            Ok(Params::MemberTerminate(p))
            if matches!(p.scope.0, TerminateScope::Remove | TerminateScope::StopAll)
        ) {
            return Order::Stop;
        }
    } else if comes_behind(method, params) {
        return Order::Behind;
    }
    Order::Ordinary
}

fn error_frame(id: u64, error: &KernelError) -> Vec<u8> {
    envelope::encode_error(id, error).unwrap_or_default()
}

// ---------------------------------------------------------------- service thread

struct ConnState {
    conn: Connection,
    shared: Arc<Shared>,
    /// The client is gone. What the kernel had read before is still carried out, and only then
    /// the attachments end (SPEC §8).
    left: bool,
    /// Noted at the login ([`payer`]).
    pays: (Payer, Option<MemberId>),
    /// When it logged in or got its last answer, and whether it has had one.
    since: u64,
    asked: bool,
}

impl ConnState {
    /// Who pays for its requests. That stays the same until its end, also when the kernel has
    /// ended it and nobody is logged in there any more.
    fn place(&self, conn: u64) -> Place {
        let (payer, member) = self.pays.clone();
        Place {
            payer,
            member,
            conn,
        }
    }
}

/// Who pays for the requests of `caller`.
fn payer(caller: &Caller) -> (Payer, Option<MemberId>) {
    let payer = match caller.principal {
        PrincipalRef::Operator(id) => Payer::Operator(id),
        PrincipalRef::Driver(id) => Payer::Driver(id),
        PrincipalRef::Observer(id) => Payer::Observer(id),
        // A session has one Swarm.
        PrincipalRef::Session(_) => {
            (caller.scopes.first()).map_or(Payer::Unknown, |s| Payer::Swarm(*s))
        }
    };
    (payer, caller.member.clone())
}

/// A request that waits for its turn.
struct Waiting {
    payload: Vec<u8>,
    id: Option<u64>,
    resumed: bool,
    behind: bool,
}

/// What waits until the kernel has settled the Swarms of a closed connection. It counts as
/// queued.
enum Parked {
    Request {
        id: u64,
        method: Method,
        params: Box<Params>,
        stop_arrival: Option<u64>,
        ready_stop: bool,
        waits_for: Vec<SwarmId>,
        /// Every Swarm that it was found to wait for since it was parked.
        waited: BTreeSet<SwarmId>,
    },
    /// It came behind a parked request of its connection, and nothing overtakes there.
    Frame { payload: Vec<u8>, id: Option<u64> },
}

/// Whether one of `parked` has waited for `swarm`.
fn awaited<'a>(mut parked: impl Iterator<Item = &'a (u64, Parked)>, swarm: &SwarmId) -> bool {
    parked.any(|(_, p)| matches!(p, Parked::Request { waited, .. } if waited.contains(swarm)))
}

struct Engine<S: Store> {
    service: Service<S>,
    /// The requests that wait for their turn, but those of observers.
    turns: Turns<Waiting>,
    /// Who pays for the settling of a Swarm: whose connection closed last.
    pays: BTreeMap<SwarmId, Place>,
    /// Microseconds since some instant.
    clock: Box<dyn FnMut() -> u64 + Send>,
    /// With their connections, in the order in which they came.
    parked: VecDeque<(u64, Parked)>,
    parked_count: BTreeMap<u64, usize>,
    stop_arrival: Option<u64>,
    stops_waiting: usize,
    hello: KernelHello,
    limits: Limits,
    conns: BTreeMap<u64, ConnState>,
    authenticated: usize,
    global: Arc<Global>,
    log: Arc<dyn Log>,
}

impl<S: Store> Swarms for Service<S> {
    fn has_authority(&self, swarm: &SwarmId) -> bool {
        self.serves_swarm(swarm)
    }

    fn others(&self, but: &BTreeSet<SwarmId>, most: usize) -> usize {
        self.served_beside(but, most)
    }
}

/// Whether a connection has no request, no answer on its way and no part of a frame. The lock of
/// `in_flight` is held, so that this cannot change before the connection is closed.
fn idle(shared: &Shared, in_flight: &BTreeSet<u64>) -> bool {
    in_flight.is_empty()
        && !shared.partial.load(Ordering::Acquire)
        && shared.out_bytes.load(Ordering::Acquire) == 0
}

impl<S: Store> Engine<S> {
    /// Whether a request waits for its turn or for the settling.
    fn has_work(&self) -> bool {
        !self.parked.is_empty() || !self.turns.is_empty()
    }

    fn budget(&self) -> usize {
        self.limits.outbound_bytes.max(twice(self.hello.max_frame))
    }

    fn open(&mut self, conn: u64, shared: Arc<Shared>) {
        match PreAuth::new(self.hello.clone()) {
            Some(pre) => {
                self.conns.insert(
                    conn,
                    ConnState {
                        conn: Connection::new(pre).with_id(ConnectionId(conn)),
                        shared,
                        left: false,
                        pays: (Payer::Unknown, None),
                        since: 0,
                        asked: false,
                    },
                );
            }
            None => close(&shared),
        }
    }

    /// The client is gone, and its place under the caps is free.
    fn closed(&mut self, conn: u64) {
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        if state.shared.authenticated.swap(false, Ordering::AcqRel) {
            self.authenticated = self.authenticated.saturating_sub(1);
        }
        state.left = true;
        let place = state.place(conn);
        lock(&self.global.places).close(conn);
        if place.payer == Payer::Unknown {
            // Nobody hears the answer to a login.
            let gone = self.turns.close(&place).len();
            self.global.queued.fetch_sub(gone, Ordering::AcqRel);
        }
        self.turns.goes_first(&place);
        self.end_if_through(conn);
    }

    /// The connection ends behind its last request.
    fn end_if_through(&mut self, conn: u64) {
        let Some(state) = self.conns.get(&conn).filter(|c| c.left) else {
            return;
        };
        let place = state.place(conn);
        if self.turns.holds(&place)
            || self.parked.iter().any(|(c, _)| *c == conn)
            || (matches!(place.payer, Payer::Observer(_))
                && (lock(&self.global.shadow_frames).iter()).any(|f| f.conn == conn))
        {
            return;
        }
        self.turns.close(&place);
        self.turns.close(&Place {
            payer: Payer::Unknown,
            member: None,
            conn,
        });
        self.conns.remove(&conn);
        // Its Driver attachments end now (SPEC §14.2). Whoever could see their leases waits until
        // these have lapsed too.
        for swarm in self.service.end_connection(ConnectionId(conn)) {
            self.pays.insert(swarm, place.clone());
        }
    }

    /// Does `work`, for which `place` pays.
    fn charge(&mut self, place: &Place, work: impl FnOnce(&mut Self)) -> u64 {
        let began = (self.clock)();
        work(self);
        let took = (self.clock)().saturating_sub(began);
        self.turns.pays(place, took);
        took
    }

    /// A request has arrived.
    fn arrives(&mut self, conn: u64, payload: Vec<u8>, id: Option<u64>) {
        self.arrives_in_order(conn, payload, id, Order::Ordinary);
    }

    fn arrives_in_order(&mut self, conn: u64, payload: Vec<u8>, id: Option<u64>, order: Order) {
        let order = if order == Order::Stop {
            if self
                .conns
                .get(&conn)
                .is_some_and(|state| matches!(state.pays.0, Payer::Operator(_)))
            {
                self.stops_waiting = self.stops_waiting.saturating_add(1);
                Order::Stop
            } else {
                Order::Ordinary
            }
        } else {
            order
        };
        self.waits(
            conn,
            Waiting {
                payload,
                id,
                resumed: false,
                behind: order == Order::Behind,
            },
            order,
        );
    }

    fn waits(&mut self, conn: u64, waiting: Waiting, order: Order) {
        match self.conns.get(&conn) {
            Some(state) => self.turns.enqueue(&state.place(conn), order, waiting),
            None => {
                self.global.queued.fetch_sub(1, Ordering::AcqRel);
                if waiting.id.is_some() {
                    lock(&self.global.places).give(conn);
                }
            }
        }
    }

    /// A request of `conn` has had its turn. When it is parked now, among `parked` others, it keeps
    /// its place. A login has none.
    fn had_its_turn(&mut self, conn: u64, id: Option<u64>, parked: usize) {
        if id.is_some() && self.parked.len() == parked {
            lock(&self.global.places).give(conn);
            let now = (self.clock)();
            if let Some(state) = self.conns.get_mut(&conn) {
                state.since = now;
                state.asked = true;
            }
        }
        self.end_if_through(conn);
    }

    /// Runs the request whose turn it is.
    fn turn(&mut self) -> bool {
        let next = if self.stops_waiting != 0 {
            self.turns.take_turn()
        } else {
            self.turns
                .pop_after_older(|w| w.behind)
                .map(|(p, w)| (p, 0, Order::Ordinary, w))
        };
        let Some((
            place,
            arrival,
            order,
            Waiting {
                payload,
                id,
                resumed,
                ..
            },
        )) = next
        else {
            return false;
        };
        self.global.queued.fetch_sub(1, Ordering::AcqRel);
        let conn = place.conn;
        let ready = if resumed {
            self.parked
                .iter()
                .position(|(c, p)| {
                    *c == conn
                        && matches!(p, Parked::Request { id: request, ready_stop: true, .. }
                    if Some(*request) == id)
                })
                .and_then(|at| self.take_parked(at).map(|(_, p)| (at, p)))
        } else {
            None
        };
        let parked = self.parked.len();
        self.stop_arrival = (order == Order::Stop).then_some(arrival);
        let took = self.charge(&place, |e| match ready {
            Some((
                at,
                Parked::Request {
                    id,
                    method,
                    params,
                    waited,
                    ..
                },
            )) => {
                e.execute(conn, id, method, *params, Some((at, waited)));
            }
            _ if resumed => {
                if let Some(id) = id {
                    e.refuse_request(conn, id);
                }
            }
            _ => e.frame(conn, payload, id),
        });
        if resumed {
            self.turns
                .block(&place, self.parked_count.contains_key(&conn));
        }
        self.stop_arrival = None;
        if order == Order::Stop && self.parked.len() == parked {
            self.stops_waiting = self.stops_waiting.saturating_sub(1);
        }
        if order == Order::Stop || self.parked.len() == parked {
            self.turns.worked(&place.payer, order, took);
        }
        self.had_its_turn(conn, id, parked);
        true
    }

    /// Runs the first request of an observer, when nobody else has one (SPEC §13.7).
    fn shadow_turn(&mut self) {
        let Some(f) = lock(&self.global.shadow_frames).pop_front() else {
            return;
        };
        self.global.queued.fetch_sub(1, Ordering::AcqRel);
        let parked = self.parked.len();
        self.frame(f.conn, f.payload, f.id);
        self.had_its_turn(f.conn, f.id, parked);
    }

    /// Goes on with what a closed connection left.
    fn settle(&mut self) {
        let place =
            (self.service.settles_next()).and_then(|s| Some((s, self.pays.get(&s)?.clone())));
        match place {
            Some((swarm, place)) => {
                self.charge(&place, Self::settle_some);
                if !self.service.is_unsettled(&swarm) {
                    self.pays.remove(&swarm);
                }
            }
            None => self.settle_some(),
        }
    }

    fn settle_some(&mut self) {
        let events = self.service.settle_some();
        self.route(&events);
        for note in self.service.take_notes() {
            self.log.warn(&format!("closed connection: {note}"));
        }
    }

    fn park(&mut self, at: usize, conn: u64, parked: Parked) {
        self.global.queued.fetch_add(1, Ordering::AcqRel);
        self.parked.insert(at, (conn, parked));
        let count = self.parked_count.entry(conn).or_default();
        *count = count.saturating_add(1);
        if let Some(state) = self.conns.get(&conn) {
            self.turns.block(&state.place(conn), true);
        }
    }

    /// Runs the first parked request that need not wait any more.
    ///
    /// Each one runs after a limited number of settling steps, whatever others do. It waits until
    /// none of its Swarms is open at the same moment. A Swarm opens in two ways only:
    /// - A connection with an attachment to it closes. The attachment ends with that, and a new
    ///   one needs a `driver.attach`, which waits behind every older request that has waited for
    ///   the Swarm ([`Self::comes_early`]). So only the attachments that were there are left.
    /// - A request asks for the first time for a Swarm that failed before. It does not try one for
    ///   which a parked request has waited ([`Service::waits_beside`]).
    ///
    /// A Swarm for which it has not waited yet can hold it up once more, and is noted then. A step
    /// settles the Swarm that waits longest or sends a part of a limited number of events.
    ///
    /// No two wait for each other: a request waits only for steps and for older ones, and it keeps
    /// its place. For the same reason requests that keep coming do not hold up an attach. One that
    /// waits for the timer ([`Service::awaits_pass`]) waits for one pass: no other attach to the
    /// Swarm runs before that, so the pass finds it settled.
    fn unpark(&mut self) {
        self.resume_parked(false);
    }

    fn resume_parked(&mut self, ordinary_only: bool) -> bool {
        let mut held = BTreeSet::new();
        let ready = (0..self.parked.len()).position(|at| {
            let Some((conn, p)) = self.parked.get(at) else {
                return false;
            };
            // The first one of a connection holds back the others.
            held.insert(*conn)
                && (!ordinary_only
                    || self
                        .conns
                        .get(conn)
                        .is_some_and(|state| !matches!(state.pays.0, Payer::Observer(_))))
                && match p {
                    Parked::Request {
                        waits_for,
                        method,
                        params,
                        stop_arrival,
                        ready_stop,
                        ..
                    } => {
                        !ready_stop
                            && (!ordinary_only || stop_arrival.is_none())
                            && !waits_for.iter().any(|s| self.service.is_unsettled(s))
                            && !self.comes_early(*conn, *method, params, at)
                    }
                    Parked::Frame { .. } => true,
                }
        });
        let Some(at) = ready else {
            return false;
        };
        if let Some((
            conn,
            Parked::Request {
                id,
                stop_arrival: Some(arrival),
                ready_stop,
                ..
            },
        )) = self.parked.get_mut(at)
            && let Some(state) = self.conns.get(conn)
        {
            *ready_stop = true;
            let waiting = Waiting {
                payload: Vec::new(),
                id: Some(*id),
                resumed: true,
                behind: false,
            };
            self.turns.wake_stop(&state.place(*conn), *arrival, waiting);
            return false;
        }
        let Some((conn, parked)) = self.take_parked(at) else {
            return false;
        };
        let Some(place) = self.conns.get(&conn).map(|c| c.place(conn)) else {
            self.global.queued.fetch_sub(1, Ordering::AcqRel);
            return false;
        };
        self.global.queued.fetch_sub(1, Ordering::AcqRel);
        let request = match &parked {
            Parked::Request { id, .. } => Some(*id),
            Parked::Frame { id, .. } => *id,
        };
        let others = self.parked.len();
        let took = self.charge(&place, |e| match parked {
            Parked::Request {
                id,
                method,
                params,
                waited,
                ..
            } => e.execute(conn, id, method, *params, Some((at, waited))),
            Parked::Frame { payload, id } => e.frame_at(conn, &payload, id, at),
        });
        self.turns
            .block(&place, self.parked_count.contains_key(&conn));
        let completed = self.parked.len() == others;
        if completed && !matches!(place.payer, Payer::Observer(_)) {
            self.turns.worked(&place.payer, Order::Ordinary, took);
        }
        self.had_its_turn(conn, request, others);
        completed
    }

    fn take_parked(&mut self, at: usize) -> Option<(u64, Parked)> {
        let (conn, parked) = self.parked.remove(at)?;
        if let Some(count) = self.parked_count.get_mut(&conn) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.parked_count.remove(&conn);
            }
        }
        Some((conn, parked))
    }

    /// Whether the request may not run yet, because
    /// - it has to come behind what the same principal has before the place `at` on another
    ///   connection ([`Params::come_behind`]), or
    /// - it attaches to a Swarm for which a request before that place has waited, or which the timer
    ///   has to reach first.
    fn comes_early(&self, conn: u64, method: Method, params: &Params, at: usize) -> bool {
        let Some(state) = self.conns.get(&conn) else {
            return false;
        };
        let whose = |conn, state: &ConnState| {
            let place = state.place(conn);
            (place.payer, place.member)
        };
        let older = || {
            let mine = whose(conn, state);
            (self.parked.iter().take(at)).any(|(c, _)| {
                *c != conn && (self.conns.get(c)).is_some_and(|s| whose(*c, s) == mine)
            })
        };
        if params.come_behind(method) && older() {
            return true;
        }
        let Params::DriverAttach(p) = params else {
            return false;
        };
        let swarm = &p.swarm_id.0;
        // A driver that may not see the Swarm need not wait, and learns nothing of it. So that is
        // read whether somebody waits or not.
        (state.conn.caller()).is_some_and(|c| self.service.caller_sees_swarm(c, swarm))
            && (awaited(self.parked.iter().take(at), swarm) || self.service.awaits_pass(swarm))
    }

    /// What the service thread does between two looks at its messages: the request whose turn it
    /// is, a part of its own work, and one request that has waited for that.
    fn round(&mut self, beat: &mut Beat) {
        let ran_parked = self.turns.stop_has_debt_without_ordinary() && self.resume_parked(true);
        if !(ran_parked && self.turns.stop_has_debt_without_ordinary()) && !self.turn() {
            self.shadow_turn();
        }
        // A step of the settling and a slice of the timer take turns, so that the time between two
        // passes does not grow with what a closed connection left.
        let due = beat.next != Next::Later || beat.last.elapsed() >= self.limits.tick_interval;
        if self.service.is_settling() && !(due && beat.settled) {
            self.settle();
            beat.settled = true;
        } else if due {
            beat.next = self.tick();
            beat.last = Instant::now();
            beat.settled = false;
        }
        if !ran_parked {
            self.unpark();
        }
    }

    /// Answers what still waits after the drain deadline: `internal`.
    fn refuse_waiting(&mut self) {
        while let Some((place, w)) = self.turns.pop() {
            self.global.queued.fetch_sub(1, Ordering::AcqRel);
            if w.resumed {
                if let Some(id) = w.id {
                    self.refuse_request(place.conn, id);
                }
            } else {
                self.refuse(place.conn, &w.payload);
            }
        }
        self.refuse_parked();
    }

    fn refuse_parked(&mut self) {
        self.parked_count.clear();
        self.stops_waiting = 0;
        for (conn, parked) in std::mem::take(&mut self.parked) {
            if matches!(
                parked,
                Parked::Request {
                    ready_stop: true,
                    ..
                }
            ) {
                // The run queue owns the response for a stop that has already woken.
                continue;
            }
            self.global.queued.fetch_sub(1, Ordering::AcqRel);
            match parked {
                Parked::Request { id, .. } => self.refuse_request(conn, id),
                Parked::Frame { payload, .. } => self.refuse(conn, &payload),
            }
        }
    }

    fn frame(&mut self, conn: u64, payload: Vec<u8>, id: Option<u64>) {
        let at = self.parked.len();
        if self.parked_count.contains_key(&conn) {
            self.park(at, conn, Parked::Frame { payload, id });
        } else {
            self.frame_at(conn, &payload, id, at);
        }
    }

    /// `at` is the place among the parked ones if it has to wait.
    fn frame_at(&mut self, conn: u64, payload: &[u8], id: Option<u64>, at: usize) {
        let budget = self.budget();
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        let shared = state.shared.clone();
        let now = if state.conn.caller().is_none() {
            Some(self.service.observe_wall())
        } else {
            None
        };
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        let verifier = PrincipalVerifier::new(self.service.store());
        let verifier = match now {
            Some(now) => verifier.at(now),
            None => verifier,
        };
        let step = state
            .conn
            .on_payload(payload, self.service.random(), &verifier);
        let epoch = verifier.epoch();
        let unread = verifier.unread();
        if let (Some(id), Some(now)) = (verifier.expired(), now) {
            self.service.record_expiry(&id, now);
        }
        if unread || matches!(step, Step::Authenticated { .. }) {
            self.service.callers_read(!unread);
        }
        // Every state change happens before the response is written: a client may send
        // its next request (or reuse the id) as soon as it reads the response.
        let release = || {
            if let Some(id) = id {
                lock(&shared.in_flight).remove(&id);
            }
            shared.preauth_pending.store(false, Ordering::Release);
        };
        match step {
            Step::Respond {
                reply,
                close: closing,
            } => {
                release();
                if let Some(reply) = reply {
                    send(&shared, &reply, false, budget);
                }
                if closing {
                    close(&shared);
                }
            }
            Step::Authenticated { reply, max_frame } => {
                // A verified token always records its principal's credential epoch.
                // Without one the identity is uncertain: refuse as at authentication,
                // so no transport caller ever goes without an epoch (Lead #292).
                let Some(epoch) = epoch else {
                    release();
                    if let Some(id) = request_id(payload) {
                        send(
                            &shared,
                            &error_frame(id, &KernelError::Unauthenticated),
                            false,
                            budget,
                        );
                    }
                    close(&shared);
                    return;
                };
                let now = (self.clock)();
                let principal = state.conn.caller().map(|c| c.principal);
                let authenticated_caller = state.conn.caller().cloned();
                let observer = match principal {
                    Some(PrincipalRef::Observer(id)) => Some(id),
                    _ => None,
                };
                // The member's state is the service's to read: a credential whose
                // member ended is refused here as at every request (SPEC §15.3).
                let refused = match (principal, authenticated_caller) {
                    (Some(PrincipalRef::Session(_)), Some(mut k)) => {
                        k.credential_epoch = Some(epoch);
                        self.service.login_check(&k).err()
                    }
                    (Some(PrincipalRef::Session(_)), None) => Some(KernelError::Unauthenticated),
                    _ => None,
                };
                // Nobody has to give way to one that is refused.
                let seat = match principal {
                    Some(p) if refused.is_none() => self.seat(conn, p),
                    _ => Err("authenticated"),
                };
                let Some(state) = self.conns.get_mut(&conn) else {
                    return;
                };
                if let Some(e) = refused {
                    release();
                    if let Some(id) = request_id(payload) {
                        send(&shared, &error_frame(id, &e), false, budget);
                    }
                    close(&shared);
                } else if let Err(full) = seat {
                    release();
                    // Closed right after `auth` succeeds, with `busy` (SPEC §8).
                    let busy = KernelError::Busy {
                        retry_after_ms: self.limits.retry_after_ms,
                    };
                    if let Some(id) = request_id(payload) {
                        send(&shared, &error_frame(id, &busy), false, budget);
                    }
                    self.log.warn(&format!("conn {conn}: {full} cap reached"));
                    close(&shared);
                } else {
                    state.conn.set_credential_epoch(epoch);
                    if let Some(caller) = state.conn.caller() {
                        state.pays = payer(caller);
                    }
                    *lock(&shared.observer) = observer;
                    // The post-auth frame limit applies to every frame after this
                    // reply, so it is in place before the reply can be read.
                    shared.max_frame.store(max_frame, Ordering::Release);
                    state.since = now;
                    lock(&self.global.places).open(state.place(conn));
                    shared.authenticated.store(true, Ordering::Release);
                    self.global.release_unauthenticated(&shared);
                    self.authenticated = self.authenticated.saturating_add(1);
                    release();
                    send(&shared, &reply, false, budget);
                    if let Some(caller) = state.conn.caller() {
                        self.log.info(&format!(
                            "conn {conn}: authenticated as {}",
                            principal_name(&caller.principal)
                        ));
                    }
                }
            }
            Step::Execute {
                id: req,
                method,
                params,
            } => {
                let Some(caller) = state.conn.caller() else {
                    release();
                    close(&shared);
                    return;
                };
                let parked = &self.parked;
                let waits_for = (self.service)
                    .waits_beside(caller, &params, true, |s| awaited(parked.iter(), s));
                let early = self.comes_early(conn, method, &params, at);
                if waits_for.is_empty() && !early {
                    self.execute(conn, req, method, params, None);
                } else {
                    let params = Box::new(params);
                    let parked = Parked::Request {
                        id: req,
                        method,
                        params,
                        stop_arrival: self.stop_arrival,
                        ready_stop: false,
                        waited: waits_for.iter().copied().collect(),
                        waits_for,
                    };
                    self.park(at, conn, parked);
                }
            }
        }
    }

    /// Finds a place for `principal`, who has just logged in on `conn`. Another connection may be
    /// closed for it. Otherwise it says which limit is reached.
    fn seat(&mut self, conn: u64, principal: PrincipalRef) -> Result<(), &'static str> {
        let now = (self.clock)();
        let attached = self.service.attached();
        let open =
            (self.conns.iter()).filter(|(_, c)| c.shared.authenticated.load(Ordering::Acquire));
        let seats: Vec<Seat> = open
            .filter_map(|(id, c)| {
                Some(Seat {
                    principal: c.conn.caller()?.principal,
                    place: c.place(*id),
                    attached: attached.contains(&ConnectionId(*id)),
                    rests: idle(&c.shared, &lock(&c.shared.in_flight)).then(|| Rest {
                        since: Duration::from_micros(now.saturating_sub(c.since)),
                        asked: c.asked,
                    }),
                })
            })
            .collect();
        // It is noted only when it stays.
        let caller = self.conns.get(&conn).and_then(|c| c.conn.caller());
        let Some((payer, member)) = caller.map(payer) else {
            return Err("authenticated");
        };
        let place = Place {
            payer,
            member,
            conn,
        };
        let rules = seats::Rules::of(&self.limits);
        match rules.admit(&seats, principal, &place, &self.service) {
            Verdict::Free => Ok(()),
            Verdict::Full(limit) => Err(limit),
            Verdict::For(other) if self.gives_way(other) => Ok(()),
            // A request has just arrived there.
            Verdict::For(_) => Err("authenticated"),
        }
    }

    /// Closes the connection of an agent, unless it has work by now.
    fn gives_way(&mut self, conn: u64) -> bool {
        let Some(shared) = self.conns.get(&conn).map(|c| c.shared.clone()) else {
            return false;
        };
        {
            let in_flight = lock(&shared.in_flight);
            if !idle(&shared, &in_flight) {
                return false;
            }
            close(&shared);
        }
        self.log.info(&format!(
            "conn {conn}: closed without work, somebody else needs the place"
        ));
        self.closed(conn);
        true
    }

    /// Runs a request that has asked for whom it has to wait. One that was `parked` at a place,
    /// where it has waited for these Swarms, can have to wait again.
    fn execute(
        &mut self,
        conn: u64,
        req: u64,
        method: Method,
        params: Params,
        parked: Option<(usize, BTreeSet<SwarmId>)>,
    ) {
        let budget = self.budget();
        let Some(state) = self.conns.get_mut(&conn) else {
            return;
        };
        let shared = state.shared.clone();
        let Some(caller) = state.conn.caller().cloned() else {
            lock(&shared.in_flight).remove(&req);
            close(&shared);
            return;
        };
        if let Some((at, mut waited)) = parked {
            let waits_for = self.service.waits_for(&caller, &params, false);
            if !waits_for.is_empty() {
                waited.extend(waits_for.iter().copied());
                let params = Box::new(params);
                let parked = Parked::Request {
                    id: req,
                    method,
                    params,
                    stop_arrival: self.stop_arrival,
                    ready_stop: false,
                    waits_for,
                    waited,
                };
                self.park(at, conn, parked);
                return;
            }
        }
        let digest = state.conn.request_digest(req);
        let reply = self.service.handle_waited(&caller, method, params, digest);
        for note in &reply.notes {
            self.log.warn(&format!("conn {conn}: {note}"));
        }
        if let Err(e) = &reply.result {
            self.log.info(&format!(
                "conn {conn}: {} -> {}",
                method.as_str(),
                e.code().as_str()
            ));
        }
        let encoded = state.conn.complete(req, &reply);
        // Before the response: a client may use the id again as soon as it reads it.
        lock(&shared.in_flight).remove(&req);
        match encoded {
            Ok(bytes) => {
                send(&shared, &bytes, false, budget);
            }
            Err(_) => close(&shared),
        }
        if reply.closes() {
            close(&shared);
        }
        self.route(&reply.events);
        // A change this request committed may have ended session
        // credentials: their connections close now, not at the next tick
        // (SPEC §15.3). Other principals keep the tick's pass.
        self.close_stale(true);
    }

    /// Routes committed events (SPEC §7.1, §9): `delivery.available` to the driver's
    /// connections; `message.state` to operators scoped to the swarm and to the
    /// driver that attested the sender. A connection negotiated below an event's
    /// `min_version` (set by the service from the Swarm's authority) never receives
    /// it (SPEC §14.1). Events never displace responses.
    /// The authenticated connections that receive a `delivery.available` or
    /// `message.state` event (see [`receives`]).
    fn audience(&self, event: &Event) -> Vec<&ConnState> {
        self.conns
            .values()
            .filter(|c| !c.left)
            .filter(|c| {
                c.conn.caller().is_some_and(|k| {
                    receives(k, event, |k, s| self.service.caller_sees_swarm(k, s))
                        && self.may_receive(k)
                })
            })
            .collect()
    }

    /// No event goes to a connection whose principal was rotated or revoked, or whose
    /// credential cannot be read (SPEC §12.2).
    fn may_receive(&self, caller: &Caller) -> bool {
        self.service.credential_current(caller).unwrap_or(false)
    }

    /// Closes the connections whose principal was rotated or revoked since they
    /// authenticated (SPEC §12.2). One with a request in flight is left to that
    /// request, which is answered `unauthenticated` and closes it. After a failed read
    /// the next tick checks again.
    /// Closes idle connections whose credential is no longer current; with
    /// `sessions_only`, only those of session credentials.
    fn close_stale(&mut self, sessions_only: bool) {
        for (conn, state) in &mut self.conns {
            let stale = !state.left
                && state.conn.caller().is_some_and(|k| {
                    (!sessions_only || k.credential_id().is_some())
                        && matches!(self.service.credential_current(k), Ok(false))
                });
            if stale && lock(&state.shared.in_flight).is_empty() {
                self.log.info(&format!(
                    "conn {conn}: principal rotated, revoked or unreadable"
                ));
                // Once only: the reader task may report the end after the next tick.
                state.conn.end();
                close(&state.shared);
            }
        }
    }

    fn route(&self, events: &[Event]) {
        let budget = self.budget();
        for event in events {
            let targets: Vec<&ConnState> = match event {
                Event::LifecycleAvailable { connection } => self
                    .conns
                    .get(&connection.0)
                    .filter(|c| {
                        c.conn
                            .caller()
                            .is_some_and(|k| k.lifecycle && self.may_receive(k))
                    })
                    .into_iter()
                    .collect(),
                Event::DeliveryAvailable { .. }
                | Event::MessageState { .. }
                | Event::InboxAvailable { .. } => self.audience(event),
            };
            let payload = event.frame().unwrap_or_default();
            self.send_event(event, &payload, &targets, budget);
        }
    }

    fn send_event(&self, event: &Event, payload: &[u8], targets: &[&ConnState], budget: usize) {
        let kind = event.name().as_str();
        if payload.is_empty() {
            self.log
                .warn(&format!("event {kind} could not be encoded; dropped"));
            return;
        }
        for target in targets {
            if !send(&target.shared, payload, true, budget) {
                self.log.warn(&format!(
                    "event {kind} ({} bytes) dropped for a connection",
                    payload.len()
                ));
            }
        }
    }

    /// Logs what the start of the service met.
    fn note_start(&mut self) {
        for note in self.service.take_notes() {
            self.log.warn(&format!("start: {note}"));
        }
    }

    /// Works on the timer pass for a short time.
    fn tick(&mut self) -> Next {
        let (events, next) = self.service.slice();
        self.route(&events);
        for note in self.service.take_notes() {
            self.log.warn(&format!("timer: {note}"));
        }
        // Once for each pass.
        if next != Next::GoOn {
            self.close_stale(false);
        }
        next
    }

    /// Answers a frame still queued after the drain deadline: `internal`.
    fn refuse(&mut self, conn: u64, payload: &[u8]) {
        if let Some(id) = request_id(payload) {
            self.refuse_request(conn, id);
        }
    }

    fn refuse_request(&mut self, conn: u64, id: u64) {
        let budget = self.budget();
        if let Some(state) = self.conns.get(&conn) {
            send(
                &state.shared,
                &error_frame(id, &KernelError::Internal),
                false,
                budget,
            );
        }
    }

    fn close_all(&mut self) {
        for state in self.conns.values() {
            close(&state.shared);
        }
        self.conns.clear();
    }
}

/// So much together may wait for clients of closed connections (SPEC §8).
const LEFT_BYTES: usize = 64 * 1_024 * 1_024;
/// Beyond that a client gets only what it takes within this time.
const AT_ONCE: Duration = Duration::from_millis(100);

/// The places after the login. The numbers of SPEC §8 follow from the queue and the connections.
fn rules(limits: &Limits) -> Rules {
    let conns = limits.authenticated.max(1);
    let own = limits
        .queue
        .checked_div(conns.saturating_mul(2))
        .unwrap_or(0)
        .clamp(1, 8);
    let shared = limits.queue.saturating_sub(own.saturating_mul(conns));
    let part = |of: usize, by: usize| of.checked_div(by).unwrap_or(0).max(1);
    Rules {
        own,
        shared,
        payer: part(shared, 4),
        bytes: limits.outbound_bytes,
        member: part(limits.in_flight, 8),
        swarm: part(limits.in_flight, 2),
        members: part(limits.in_flight.saturating_mul(3), 4),
        observers: limits.shadow_queue,
    }
}

/// Two frames of `max_frame`: the outbound budget is never below it (SPEC §8).
fn twice(max_frame: u32) -> usize {
    usize::try_from(max_frame)
        .unwrap_or(usize::MAX)
        .saturating_mul(2)
}

fn principal_name(p: &PrincipalRef) -> String {
    p.to_string()
}

/// When the timer goes on.
struct Beat {
    last: Instant,
    /// The timer has more to do: it goes on after the next request, or at once without one.
    next: Next,
    /// The last turn was a step of the settling.
    settled: bool,
}

impl Beat {
    fn new() -> Self {
        Self {
            last: Instant::now(),
            next: Next::Later,
            settled: false,
        }
    }
}

/// So many messages are taken before the next piece of work.
const MESSAGES_AT_ONCE: usize = 4_096;

fn run_engine<S: Store>(mut engine: Engine<S>, rx: mpsc::Receiver<ToService>) -> Report<S> {
    let mut beat = Beat::new();
    let mut deadline: Option<Instant> = None;
    let global = engine.global.clone();
    engine.note_start();
    let mut open = true;
    loop {
        let shadow = !lock(&global.shadow_frames).is_empty();
        let wait = match beat.next {
            _ if engine.service.is_settling() || engine.has_work() || shadow => Duration::ZERO,
            Next::GoOn | Next::Again => Duration::ZERO,
            Next::Later => (engine.limits.tick_interval).saturating_sub(beat.last.elapsed()),
        };
        // All that has arrived, so that everybody who wants something has a turn.
        let mut message = rx.recv_timeout(wait);
        for taken in 1..=MESSAGES_AT_ONCE {
            match message {
                Ok(ToService::Open { conn, shared }) => engine.open(conn, shared),
                Ok(ToService::Frame { conn, payload, id }) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        global.queued.fetch_sub(1, Ordering::AcqRel);
                        engine.refuse(conn, &payload);
                    } else {
                        engine.arrives(conn, payload, id);
                    }
                }
                Ok(ToService::Ordered {
                    conn,
                    payload,
                    id,
                    order,
                }) => {
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        global.queued.fetch_sub(1, Ordering::AcqRel);
                        engine.refuse(conn, &payload);
                    } else {
                        engine.arrives_in_order(conn, payload, Some(id), order);
                    }
                }
                Ok(ToService::QueueShareDrops {
                    observer,
                    window,
                    count,
                }) => engine
                    .service
                    .note_queue_share_drops(observer, window, count),
                Ok(ToService::Closed { conn }) => engine.closed(conn),
                Ok(ToService::Shutdown { deadline: d }) => deadline = Some(d),
                Ok(ToService::Wake) => {}
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
            // Only what is handled is taken: the last one stays in the channel.
            if taken == MESSAGES_AT_ONCE {
                break;
            }
            message = rx.try_recv().map_err(|e| match e {
                mpsc::TryRecvError::Empty => RecvTimeoutError::Timeout,
                mpsc::TryRecvError::Disconnected => RecvTimeoutError::Disconnected,
            });
        }
        // A stop that was announced ends below, also when nobody can send any more.
        if !open && deadline.is_none() && !engine.has_work() {
            break;
        }
        engine.round(&mut beat);
        if let Some(d) = deadline
            && (global.queued.load(Ordering::Acquire) == 0 || Instant::now() >= d)
        {
            // Frames that raced the shutdown are answered with `internal`.
            let late = Instant::now() >= d;
            engine.refuse_waiting();
            while let Ok(msg) = rx.try_recv() {
                if let ToService::Frame { conn, payload, .. }
                | ToService::Ordered { conn, payload, .. } = msg
                {
                    global.queued.fetch_sub(1, Ordering::AcqRel);
                    engine.refuse(conn, &payload);
                }
            }
            let waiting: Vec<ShadowFrame> = lock(&global.shadow_frames).drain(..).collect();
            for f in waiting {
                global.queued.fetch_sub(1, Ordering::AcqRel);
                engine.refuse(f.conn, &f.payload);
            }
            let drained = !late;
            engine.close_all();
            return Report {
                drained,
                service: engine.service,
            };
        }
    }
    engine.close_all();
    Report {
        drained: false,
        service: engine.service,
    }
}

/// Answers an observer request that does not fit in the shadow share at once (SPEC
/// §13.7): `paseo.shadow.submit` with every item `dropped` / `queue_share`, `paseo.shadow.gap`
/// with `busy`, and any other method with `forbidden` (not an observer method). Returns the frame and, for a submission, the drops to count.
fn shadow_full(
    request: u64,
    method: Method,
    params: envelope::Object,
    retry_after_ms: u64,
) -> (Vec<u8>, Option<(WindowId, u64)>) {
    match method {
        Method::Extension(ExtMethod::ShadowSubmit) => {}
        // The observer's other method waits for room.
        Method::Extension(ExtMethod::ShadowGap) => {
            let busy = KernelError::Busy { retry_after_ms };
            return (error_frame(request, &busy), None);
        }
        // Nothing else is an observer method (SPEC §13.2): the same answer the
        // service gives, whatever the queue state.
        _ => return (error_frame(request, &KernelError::Forbidden), None),
    }
    let decoded = match envelope::parse_params(method, params) {
        Ok(Params::Extension(ExtParams::ShadowSubmit(p))) => p.decode(),
        Ok(_) => Err(KernelError::Internal),
        Err(e) => Err(e),
    };
    let (window, items) = match decoded {
        Ok(d) => d,
        Err(e) => return (error_frame(request, &e), None),
    };
    let results: Vec<SubmitItemResult> = items
        .iter()
        .map(|i| SubmitItemResult {
            observation_id: i.observation.head().observation_id.clone(),
            status: SubmitStatus::Dropped,
            reason: Some(ResultReason::QueueShare),
        })
        .collect();
    let count = u64::try_from(results.len()).unwrap_or(u64::MAX);
    match envelope::encode_response(request, &ShadowSubmitResult { results }) {
        Ok(frame) => (frame, Some((window.0, count))),
        Err(e) => (error_frame(request, &e), None),
    }
}

// ---------------------------------------------------------------- tokio side

/// Serves `listener` until `shutdown` completes, then drains (SPEC §12.1 order: the
/// caller removes `discovery.json` before triggering `shutdown`). Accepts only peers
/// whose user ID is `owner_uid`. A caller that announces the kernel before this calls
/// [`Service::start`] first; it runs here when it did not.
pub async fn serve<S: Store + Send + 'static>(
    listener: UnixListener,
    mut service: Service<S>,
    hello: KernelHello,
    limits: Limits,
    owner_uid: u32,
    shutdown: impl std::future::Future<Output = ()>,
    log: Arc<dyn Log>,
) -> Result<Report<S>, KernelError> {
    service.start()?;
    let global = Arc::new(Global {
        queued: AtomicUsize::new(0),
        places: Mutex::new(Places::new(rules(&limits))),
        shadow_frames: Mutex::new(VecDeque::new()),
        unauthenticated: AtomicUsize::new(0),
        left: AtomicUsize::new(0),
        shutting_down: AtomicBool::new(false),
    });
    let (tx, rx) = mpsc::channel::<ToService>();
    let (done_tx, done_rx) = oneshot::channel();
    let began = Instant::now();
    let engine = Engine {
        service,
        turns: Turns::default(),
        pays: BTreeMap::new(),
        clock: Box::new(move || u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX)),
        parked: VecDeque::new(),
        parked_count: BTreeMap::new(),
        stop_arrival: None,
        stops_waiting: 0,
        hello,
        limits,
        conns: BTreeMap::new(),
        authenticated: 0,
        global: global.clone(),
        log: log.clone(),
    };
    std::thread::Builder::new()
        .name("swarm-kernel-service".into())
        .spawn(move || {
            let report = run_engine(engine, rx);
            let _ = done_tx.send(report);
        })
        .map_err(|_| KernelError::Internal)?;

    let next_conn = AtomicU64::new(1);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let conn = next_conn.fetch_add(1, Ordering::Relaxed);
                let cred = stream.peer_cred();
                let peer_ok = cred.as_ref().is_ok_and(|c| c.uid() == owner_uid);
                if !peer_ok {
                    log.warn(&format!("conn {conn}: refused: peer is not the kernel home's owner"));
                    continue;
                }
                if global.unauthenticated.load(Ordering::Acquire) >= limits.unauthenticated {
                    // Closed at once, without reading (SPEC §5).
                    log.warn(&format!("conn {conn}: refused: unauthenticated cap"));
                    continue;
                }
                let pid = cred.ok().and_then(|c| c.pid());
                log.info(&format!("conn {conn}: opened, peer pid {pid:?}"));
                global.unauthenticated.fetch_add(1, Ordering::AcqRel);
                let (out_tx, out_rx) = amsc::unbounded_channel();
                let shared = Arc::new(Shared {
                    authenticated: AtomicBool::new(false),
                    counts_unauthenticated: AtomicBool::new(true),
                    max_frame: AtomicU32::new(PRE_AUTH_MAX_FRAME),
                    in_flight: Mutex::new(BTreeSet::new()),
                    partial: AtomicBool::new(false),
                    preauth_pending: AtomicBool::new(false),
                    out: out_tx,
                    out_bytes: AtomicUsize::new(0),
                    closing: watch::Sender::new(false),
                    observer: Mutex::new(None),
                });
                if tx.send(ToService::Open { conn, shared: shared.clone() }).is_err() {
                    break;
                }
                let (read, write) = stream.into_split();
                tokio::spawn(writer(write, out_rx, conn, shared.clone(), global.clone(), limits, log.clone()));
                tokio::spawn(reader(read, conn, shared, global.clone(), tx.clone(), limits, log.clone()));
            }
        }
    }
    // Stop accepting, then let the service thread drain up to the deadline.
    global.shutting_down.store(true, Ordering::Release);
    drop(listener);
    let now = Instant::now();
    let deadline = now.checked_add(limits.drain_deadline).unwrap_or(now);
    let _ = tx.send(ToService::Shutdown { deadline });
    drop(tx);
    done_rx.await.map_err(|_| KernelError::Internal)
}

/// Why [`writer`] stopped before the end of a frame.
enum Unwritten {
    Failed,
    /// The peer takes nothing: [`Limits::write_stall`] passed without one more byte.
    Stalled,
}

async fn write_frame(
    write: &mut OwnedWriteHalf,
    mut bytes: &[u8],
    stall: std::time::Duration,
) -> Result<(), Unwritten> {
    while !bytes.is_empty() {
        match tokio::time::timeout(stall, write.write(bytes)).await {
            Err(_) => return Err(Unwritten::Stalled),
            Ok(Err(_) | Ok(0)) => return Err(Unwritten::Failed),
            Ok(Ok(n)) => bytes = bytes.get(n..).unwrap_or_default(),
        }
    }
    Ok(())
}

/// What waits for a client whose connection is closed. It counts until the writer has ended.
struct Left<'a> {
    global: &'a Global,
    bytes: usize,
}

impl Left<'_> {
    /// Whether there is room for `bytes` (SPEC §8).
    fn takes(&mut self, bytes: usize) -> bool {
        self.bytes = bytes;
        let others = self.global.left.fetch_add(bytes, Ordering::AcqRel);
        others.saturating_add(bytes) <= LEFT_BYTES
    }
}

impl Drop for Left<'_> {
    fn drop(&mut self) {
        self.global.left.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Writes the queued frames. A peer that does not read cannot hold this task: it ends
/// when one write stalls for too long, and a short time after the connection was closed.
async fn writer(
    mut write: OwnedWriteHalf,
    mut rx: amsc::UnboundedReceiver<Out>,
    conn: u64,
    shared: Arc<Shared>,
    global: Arc<Global>,
    limits: Limits,
    log: Arc<dyn Log>,
) {
    let mut left = Left {
        global: &global,
        bytes: 0,
    };
    let too_late = async {
        closing(&shared).await;
        let mut time = limits.close_deadline;
        if !left.takes(shared.out_bytes.load(Ordering::Acquire)) {
            log.warn(&format!(
                "conn {conn}: too much waits for closed connections"
            ));
            time = time.min(AT_ONCE);
        }
        tokio::time::sleep(time).await;
    };
    tokio::pin!(too_late);
    while let Some(Out::Frame(bytes)) = rx.recv().await {
        let written = tokio::select! {
            w = write_frame(&mut write, &bytes, limits.write_stall) => w,
            () = &mut too_late => break,
        };
        match written {
            Ok(()) => {
                shared.out_bytes.fetch_sub(bytes.len(), Ordering::AcqRel);
            }
            Err(Unwritten::Stalled) => {
                log.warn(&format!("conn {conn}: closed: the client does not read"));
                break;
            }
            Err(Unwritten::Failed) => break,
        }
    }
    let _ = write.shutdown().await;
    close(&shared);
}

/// Gives `decoder` the frame limit in force now and returns it. The service raises it
/// once, before it sends the `auth` reply.
fn apply_limit(decoder: &mut FrameDecoder, shared: &Shared) -> Result<u32, frame::FrameError> {
    let limit = shared.max_frame.load(Ordering::Acquire);
    if decoder.limit() != limit {
        decoder.set_limit(limit)?;
    }
    Ok(limit)
}

async fn reader(
    mut read: OwnedReadHalf,
    conn: u64,
    shared: Arc<Shared>,
    global: Arc<Global>,
    tx: mpsc::Sender<ToService>,
    limits: Limits,
    log: Arc<dyn Log>,
) {
    let mut decoder = FrameDecoder::new();
    let mut buf = vec![0u8; READ_CHUNK];
    let handshake = tokio::time::sleep(limits.handshake_deadline);
    tokio::pin!(handshake);
    let mut handshaking = true;
    let budget = limits.outbound_bytes.max(twice(MAX_FRAME));
    'conn: while let Ok(limit) = apply_limit(&mut decoder, &shared) {
        // Never buffer more than one maximal frame and its header.
        let room = usize::try_from(limit)
            .unwrap_or(0)
            .saturating_add(4)
            .saturating_sub(decoder.buffered())
            .min(READ_CHUNK);
        if room == 0 {
            break;
        }
        let Some(chunk) = buf.get_mut(..room) else {
            break;
        };
        let n = tokio::select! {
            () = &mut handshake, if handshaking => {
                // The service can have authenticated the connection during this wait.
                if shared.authenticated.load(Ordering::Acquire) {
                    handshaking = false;
                    continue;
                }
                log.info(&format!("conn {conn}: handshake deadline"));
                break;
            }
            () = closing(&shared) => break,
            r = read.read(chunk) => match r {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            },
        };
        let Some(data) = buf.get(..n) else { break };
        shared.partial.store(true, Ordering::Release);
        // The limit can have risen during this wait. A client sends its first long frame
        // after it has read the `auth` reply, so the new limit is in place by now.
        if apply_limit(&mut decoder, &shared).is_err() || decoder.push(data).is_err() {
            break;
        }
        loop {
            let payload = match decoder.next_frame() {
                Ok(Some(p)) => p,
                Ok(None) => {
                    let partial = decoder.buffered() > 0;
                    shared.partial.store(partial, Ordering::Release);
                    break;
                }
                // An oversized or empty frame: close without a response (SPEC §3).
                Err(_) => break 'conn,
            };
            if global.shutting_down.load(Ordering::Acquire) || *shared.closing.borrow() {
                break 'conn;
            }
            // One decoder: the strict envelope decoder of proto. Anything that is not a
            // well-formed request is closed here and never reaches the service (SPEC
            // §3 rule 6, §4): with `protocol_error` when it carries a valid id.
            let (request, method, params) = match envelope::decode(&payload) {
                Ok(Envelope::Request { id, method, params }) => (id, method, params),
                Ok(Envelope::Event { .. }) => break 'conn,
                Ok(Envelope::Response { id, .. } | Envelope::Error { id, .. }) => {
                    let e = KernelError::Protocol("clients send only requests");
                    send(&shared, &error_frame(id, &e), false, budget);
                    break 'conn;
                }
                Err(e) => {
                    if let Some(id) = e.id {
                        send(&shared, &error_frame(id, &e.error), false, budget);
                    }
                    break 'conn;
                }
            };
            let ask = Ask {
                bytes: payload.len(),
                acts: acts(method, &params),
            };
            let observer = *lock(&shared.observer);
            if let Some(observer) = observer {
                // Observer traffic waits in the shadow share and never answers `busy`
                // to a submission (SPEC §13.7).
                let mut in_flight = lock(&shared.in_flight);
                if *shared.closing.borrow() {
                    break 'conn;
                }
                if in_flight.contains(&request) {
                    drop(in_flight);
                    let e = KernelError::Protocol("request id is already in flight");
                    send(&shared, &error_frame(request, &e), false, budget);
                    break 'conn;
                }
                let full =
                    in_flight.len() >= limits.in_flight || !lock(&global.places).take(conn, ask);
                if full {
                    drop(in_flight);
                    let (frame, drops) =
                        shadow_full(request, method, params, limits.retry_after_ms);
                    send(&shared, &frame, false, budget);
                    if let Some((window, count)) = drops
                        && tx
                            .send(ToService::QueueShareDrops {
                                observer,
                                window,
                                count,
                            })
                            .is_err()
                    {
                        break 'conn;
                    }
                    continue;
                }
                in_flight.insert(request);
                drop(in_flight);
                global.queued.fetch_add(1, Ordering::AcqRel);
                lock(&global.shadow_frames).push_back(ShadowFrame {
                    conn,
                    payload,
                    id: Some(request),
                });
                if tx.send(ToService::Wake).is_err() {
                    break 'conn;
                }
                continue;
            }
            let id = if shared.authenticated.load(Ordering::Acquire) {
                let mut in_flight = lock(&shared.in_flight);
                if *shared.closing.borrow() {
                    break 'conn;
                }
                if in_flight.contains(&request) {
                    drop(in_flight);
                    let e = KernelError::Protocol("request id is already in flight");
                    send(&shared, &error_frame(request, &e), false, budget);
                    break 'conn;
                }
                let busy =
                    in_flight.len() >= limits.in_flight || !lock(&global.places).take(conn, ask);
                if busy {
                    // Same encoding and retry_after_ms as the service's `busy`; the id
                    // is not marked in flight and the connection stays open.
                    drop(in_flight);
                    let e = KernelError::Busy {
                        retry_after_ms: limits.retry_after_ms,
                    };
                    send(&shared, &error_frame(request, &e), false, budget);
                    continue;
                }
                in_flight.insert(request);
                Some(request)
            } else {
                // One request at a time before authentication; a second closes.
                if shared.preauth_pending.swap(true, Ordering::AcqRel) {
                    break 'conn;
                }
                None
            };
            global.queued.fetch_add(1, Ordering::AcqRel);
            let message = match id.map(|id| (id, request_order(method, params))) {
                Some((id, order @ (Order::Behind | Order::Stop))) => ToService::Ordered {
                    conn,
                    payload,
                    id,
                    order,
                },
                _ => ToService::Frame { conn, payload, id },
            };
            if tx.send(message).is_err() {
                global.queued.fetch_sub(1, Ordering::AcqRel);
                break 'conn;
            }
        }
    }
    global.release_unauthenticated(&shared);
    close(&shared);
    let _ = tx.send(ToService::Closed { conn });
    log.info(&format!("conn {conn}: closed"));
}

/// Whether a connection authenticated as `caller` receives `event` (SPEC §7.1, §9,
/// §14.1). `delivery.available` goes to the driver's connections,
/// and `message.state` to the driver that attested the sender, if one did, and to operators
/// that see the Swarm (`sees_swarm`); observers receive no events (SPEC §13.2).
/// `lifecycle.available` names its one connection and is routed by the caller.
fn receives(
    caller: &Caller,
    event: &Event,
    sees_swarm: impl FnOnce(&Caller, &SwarmId) -> bool,
) -> bool {
    match event {
        Event::DeliveryAvailable { driver } => caller.principal == PrincipalRef::Driver(*driver),
        Event::MessageState { swarm, driver, .. } => match caller.principal {
            PrincipalRef::Driver(d) => Some(d) == *driver,
            PrincipalRef::Operator(_) => sees_swarm(caller, swarm),
            // A session reads states with message.get and message.list; its
            // own event is `inbox.available`.
            PrincipalRef::Observer(_) | PrincipalRef::Session(_) => false,
        },
        Event::LifecycleAvailable { .. } => false,
        Event::InboxAvailable { swarm, member } => {
            matches!(caller.principal, PrincipalRef::Session(_))
                && caller.scopes.contains(swarm)
                && caller.member.as_ref() == Some(member)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn global() -> Global {
        Global {
            queued: AtomicUsize::new(0),
            places: Mutex::new(Places::new(rules(&Limits::default()))),
            shadow_frames: Mutex::new(VecDeque::new()),
            unauthenticated: AtomicUsize::new(0),
            left: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
        }
    }

    /// An authenticated connection without a service, and what is queued for its client.
    fn open() -> (Arc<Shared>, amsc::UnboundedReceiver<Out>) {
        let (out, queued) = amsc::unbounded_channel();
        let shared = Shared {
            authenticated: AtomicBool::new(true),
            counts_unauthenticated: AtomicBool::new(false),
            max_frame: AtomicU32::new(MAX_FRAME),
            in_flight: Mutex::new(BTreeSet::new()),
            partial: AtomicBool::new(false),
            preauth_pending: AtomicBool::new(false),
            out,
            out_bytes: AtomicUsize::new(0),
            closing: watch::Sender::new(false),
            observer: Mutex::new(None),
        };
        (Arc::new(shared), queued)
    }

    fn block_on(test: impl Future<Output = ()>) {
        let mut runtime = tokio::runtime::Builder::new_current_thread();
        let test = async {
            let limit = std::time::Duration::from_secs(20);
            tokio::time::timeout(limit, test).await.expect("it hangs");
        };
        runtime.enable_all().build().unwrap().block_on(test);
    }

    /// No request goes to the service once the connection is closed, also when it has
    /// arrived already (SPEC §8).
    #[test]
    fn a_closed_connection_hands_over_no_request() {
        block_on(async {
            for round in 0..40 {
                let (shared, _queued) = open();
                let (ours, mut client) = tokio::net::UnixStream::pair().unwrap();
                let request = br#"{"id":1,"method":"swarm.list","params":{}}"#;
                let bytes = frame::encode_frame(request, MAX_FRAME).unwrap();
                client.write_all(&bytes).await.unwrap();
                // The reader now finds the request and the close at the same time.
                ours.readable().await.unwrap();
                if round > 0 {
                    close(&shared);
                }
                let (tx, rx) = mpsc::channel();
                let (read, _write) = ours.into_split();
                let global = Arc::new(global());
                let who = Payer::Operator(swarm_kernel_core::ids::OperatorId::from_u128(1));
                lock(&global.places).open(Place {
                    conn: 1,
                    payer: who,
                    member: None,
                });
                drop(client);
                let limits = Limits::default();
                reader(read, 1, shared, global, tx, limits, Arc::new(crate::NoLog)).await;
                let handed = rx.iter().filter(|m| matches!(m, ToService::Frame { .. }));
                assert_eq!(handed.count(), usize::from(round == 0), "round {round}");
            }
        });
    }

    /// The kernel closes a connection while a request is about to get in there: it does not.
    #[test]
    fn a_request_that_comes_with_the_close_does_not_get_in() {
        let (shared, _queued) = open();
        let (tx, rx) = mpsc::channel();
        let held = shared.clone();
        let in_flight = lock(&held.in_flight);
        std::thread::scope(|s| {
            let shared = shared.clone();
            let reads = shared.clone();
            s.spawn(move || {
                block_on(async {
                    let (ours, mut client) = tokio::net::UnixStream::pair().unwrap();
                    let request = br#"{"id":1,"method":"swarm.list","params":{}}"#;
                    let bytes = frame::encode_frame(request, MAX_FRAME).unwrap();
                    client.write_all(&bytes).await.unwrap();
                    let (read, _write) = ours.into_split();
                    let global = Arc::new(global());
                    let who = Payer::Operator(swarm_kernel_core::ids::OperatorId::from_u128(1));
                    lock(&global.places).open(Place {
                        conn: 1,
                        payer: who,
                        member: None,
                    });
                    let limits = Limits::default();
                    reader(read, 1, reads, global, tx, limits, Arc::new(crate::NoLog)).await;
                });
            });
            // It has the request and waits for the lock.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let marked = loop {
                if shared.partial.load(Ordering::Acquire) {
                    break true;
                }
                if std::time::Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(1));
            };
            if marked {
                std::thread::sleep(Duration::from_millis(100));
            }
            close(&shared);
            drop(in_flight);
            assert!(
                marked,
                "the reader did not mark the frame before waiting for the lock"
            );
        });
        assert!(lock(&shared.in_flight).is_empty());
        assert!(!rx.iter().any(|m| matches!(m, ToService::Frame { .. })));
    }

    /// SPEC §8: what waits for the clients of closed connections has a limit together. Beyond it a
    /// client gets only what it takes at once.
    #[test]
    fn answers_for_closed_connections_have_a_limit() {
        block_on(async {
            // What others left, the frames of this one, and whether it keeps its time.
            for (others, frames, waits) in [
                (0, 8, true),
                (LEFT_BYTES - 1_000_000, 8, false),
                (LEFT_BYTES, 0, true),
            ] {
                let (shared, queued) = open();
                let (ours, mut client) = tokio::net::UnixStream::pair().unwrap();
                let (_read, write) = ours.into_split();
                let limits = Limits {
                    close_deadline: Duration::from_secs(1),
                    ..Limits::default()
                };
                let global = Arc::new(global());
                global.left.store(others, Ordering::Release);
                for _ in 0..frames {
                    assert!(send(&shared, &[b' '; 1_000_000], false, usize::MAX));
                }
                assert!(send(&shared, b"last", false, usize::MAX));
                close(&shared);
                let began = Instant::now();
                let log = Arc::new(crate::NoLog);
                writer(write, queued, 1, shared, global.clone(), limits, log).await;
                let took = began.elapsed();
                assert_eq!(
                    global.left.load(Ordering::Acquire),
                    others,
                    "it is given back"
                );
                if frames == 0 {
                    let mut got = Vec::new();
                    client.read_to_end(&mut got).await.unwrap();
                    assert_eq!(
                        got.get(4..),
                        Some(&b"last"[..]),
                        "a short one always goes out"
                    );
                } else {
                    assert_eq!(took >= limits.close_deadline, waits, "{others}: {took:?}");
                }
            }
        });
    }

    /// The stall limit starts again whenever the socket takes more bytes (SPEC §8): one frame
    /// may take much longer than the limit. The client is slow for a time, not for a number of
    /// reads: how much one read returns differs, about 8 KiB on macOS and more on Linux.
    /// After each pause it takes what is there, up to 128 KiB: Linux wakes the writer only
    /// when most of the socket's buffer is empty again.
    #[test]
    fn a_frame_may_take_longer_than_the_stall_limit() {
        block_on(async {
            let stall = std::time::Duration::from_millis(500);
            let slow = std::time::Duration::from_millis(1_200);
            let bytes = &vec![7u8; 4 * 1_024 * 1_024][..];
            for most in [8 * 1_024, 128 * 1_024] {
                let (ours, mut client) = tokio::net::UnixStream::pair().unwrap();
                let (read, mut write) = ours.into_split();
                drop(read);
                let start = std::time::Instant::now();
                let client = async {
                    let (mut all, mut buf) = (0, vec![0u8; most]);
                    loop {
                        if start.elapsed() < slow {
                            tokio::time::sleep(stall / 10).await;
                        }
                        let mut taken = client.read(&mut buf).await.unwrap();
                        if taken == 0 {
                            break all;
                        }
                        while taken < 128 * 1_024 {
                            match client.try_read(&mut buf) {
                                Ok(n) if n > 0 => taken += n,
                                _ => break,
                            }
                        }
                        all += taken;
                    }
                };
                // Ends with its half of the stream closed, so the client ends too.
                let writer = async move {
                    let written = write_frame(&mut write, bytes, stall).await;
                    (written, start.elapsed())
                };
                let ((written, took), all) = tokio::join!(writer, client);
                assert!(written.is_ok(), "reads of {most} bytes, {took:?}");
                assert_eq!(all, bytes.len(), "reads of {most} bytes");
                assert!(
                    took.as_millis() > 1_000,
                    "too fast to say anything: {took:?}, reads of {most} bytes"
                );
            }
        });
    }

    /// What the client has taken no longer counts for the outbound queue.
    #[test]
    fn a_written_frame_frees_its_place_in_the_queue() {
        block_on(async {
            let (shared, queued) = open();
            let (ours, mut client) = tokio::net::UnixStream::pair().unwrap();
            let (_read, write) = ours.into_split();
            let limits = Limits::default();
            let log = Arc::new(crate::NoLog);
            tokio::spawn(writer(
                write,
                queued,
                1,
                shared.clone(),
                Arc::new(global()),
                limits,
                log,
            ));
            let mut buf = [0u8; 104];
            for n in 0..10 {
                assert!(send(&shared, &[b' '; 100], false, 150), "frame {n}");
                client.read_exact(&mut buf).await.unwrap();
                while shared.out_bytes.load(Ordering::Acquire) > 0 {
                    tokio::task::yield_now().await;
                }
            }
            // After the close nothing is added.
            close(&shared);
            assert!(!send(&shared, b" ", false, 150));
        });
    }

    // ------------------------------------------------ event audience (P3-11a)

    mod audience {
        use super::super::receives;
        use swarm_kernel_core::ids::{DriverId, OperatorId, SwarmId};
        use swarm_kernel_server::Event;
        use swarm_kernel_server::caller::Caller;

        fn swarm() -> SwarmId {
            SwarmId::from_u128(1)
        }

        fn driver() -> DriverId {
            DriverId::from_u128(2)
        }

        fn available() -> Event {
            Event::DeliveryAvailable { driver: driver() }
        }

        fn state() -> Event {
            Event::MessageState {
                swarm: swarm(),
                driver: Some(driver()),
                params: serde_json::from_value(serde_json::json!({
                    "message_id": {"swarm_id": swarm().to_string(),
                        "origin_node": "node_0123456789ABCDEFGHJKMNPQRS", "origin_seq": 1},
                    "delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                    "state": "queued", "outcome_unknown": false}))
                .unwrap(),
            }
        }

        fn operator() -> Caller {
            Caller::operator(OperatorId::from_u128(3), [swarm()])
        }

        fn own_driver() -> Caller {
            Caller::driver(driver(), [swarm()], false)
        }

        /// SPEC §9: work goes to its driver, a state to the attesting driver and to operators.
        #[test]
        fn an_event_reaches_its_driver_and_a_state_the_operators() {
            let sees = |_: &Caller, _: &SwarmId| true;
            for (event, operator_receives) in [(available(), false), (state(), true)] {
                assert!(receives(&own_driver(), &event, sees), "{event:?}");
                assert_eq!(
                    receives(&operator(), &event, sees),
                    operator_receives,
                    "{event:?}"
                );
            }
        }

        /// Another driver, an operator that does not see the Swarm and observers receive
        /// nothing; `lifecycle.available` is routed by connection, not here.
        #[test]
        fn nobody_else_receives_an_event() {
            let other = Caller::driver(DriverId::from_u128(9), [swarm()], false);
            let observer =
                Caller::observer(swarm_kernel_core::ids::ObserverId::from_u128(4), [swarm()]);
            for event in [available(), state()] {
                assert!(!receives(&other, &event, |_, _| true));
                assert!(!receives(&observer, &event, |_, _| true));
                assert!(!receives(&operator(), &event, |_, _| false));
            }
            let lifecycle = Event::LifecycleAvailable {
                connection: swarm_kernel_server::caller::ConnectionId(1),
            };
            assert!(!receives(&own_driver(), &lifecycle, |_, _| true));
        }
    }

    /// SPEC §15.9: `inbox.available` goes to the member's own session connections.
    #[test]
    fn an_inbox_hint_reaches_only_its_member() {
        use swarm_kernel_core::ids::{CredentialId, DriverId, OperatorId};
        let swarm = SwarmId::from_u128(1);
        let bob: swarm_kernel_core::ids::MemberId = "bob".parse().unwrap();
        let event = Event::InboxAvailable {
            swarm,
            member: bob.clone(),
        };
        let session = |member: Option<&str>, swarm| Caller {
            member: member.map(|m| m.parse().unwrap()),
            ..Caller::session(CredentialId::from_u128(5), swarm)
        };
        let named = |c: Caller| Caller {
            member: Some(bob.clone()),
            ..c
        };
        for (caller, want) in [
            (session(Some("bob"), swarm), true),
            (session(Some("alice"), swarm), false),
            (session(Some("bob"), SwarmId::from_u128(2)), false),
            (session(None, swarm), false),
            (
                named(Caller::operator(OperatorId::from_u128(3), [swarm])),
                false,
            ),
            (
                named(Caller::driver(DriverId::from_u128(2), [swarm], false)),
                false,
            ),
        ] {
            let got = receives(&caller, &event, |_, _| true);
            assert_eq!(got, want, "{caller:?}");
        }
    }

    // ------------------------------------------------ ended credentials (P3-30)

    mod ended_credentials {
        use super::super::*;
        use super::global;
        use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
        use swarm_kernel_core::traits::WallMs;
        use swarm_kernel_server::auth::{revoke_principal, rotate_principal};
        use swarm_kernel_testkit::backend::FixtureStore;
        use swarm_kernel_testkit::fakes::{Failpoints, ManualClock, SeededRandom};
        use swarm_kernel_testkit::harness::{Harness, SWARM};
        use swarm_kernel_testkit::store::MemoryStore;

        const AT: WallMs = WallMs(1_700_000_000_000);
        const OPERATOR: u64 = 1;
        const DRIVER: u64 = 2;
        const OBSERVER: u64 = 3;
        /// Another connection of the driver, whose leases stay.
        const STAYS: u64 = 4;

        /// A short request of the client itself.
        const ONE: Ask = Ask {
            bytes: 1,
            acts: None,
        };

        struct Kit<S: Store = MemoryStore> {
            engine: Engine<S>,
            principals: BTreeMap<u64, Caller>,
            received: BTreeMap<u64, amsc::UnboundedReceiver<Out>>,
        }

        impl Kit {
            /// An operator, its driver and its observer, each with one idle connection.
            fn new() -> Self {
                let op = "op_0123456789ABCDEFGHJKMNPQRS";
                let h = Harness::<MemoryStore>::from_fixture(&serde_json::json!({"principals": {
                    "op": {"kind": "operator", "id": op, "scopes": [SWARM]},
                    "drv": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": [SWARM], "capabilities": ["lifecycle"]},
                    "obs": {"kind": "observer", "id": "obs_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": [SWARM]}}}))
                .unwrap();
                Self::over(h)
            }
        }

        impl<S: Store + FixtureStore> Kit<S> {
            fn over(h: Harness<S>) -> Self {
                let principals: BTreeMap<u64, Caller> =
                    [(OPERATOR, "op"), (DRIVER, "drv"), (OBSERVER, "obs")]
                        .map(|(conn, label)| (conn, h.caller(label).unwrap()))
                        .into();
                let mut kit = Self {
                    engine: Engine {
                        turns: Turns::default(),
                        pays: BTreeMap::new(),
                        // Each piece of work takes the same time.
                        clock: {
                            let mut now = 0_u64;
                            Box::new(move || {
                                now = now.saturating_add(1);
                                now
                            })
                        },
                        parked: VecDeque::new(),
                        parked_count: BTreeMap::new(),
                        stop_arrival: None,
                        stops_waiting: 0,
                        service: h.service,
                        hello: KernelHello {
                            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
                            instance: KernelInstanceId::from_u128(2),
                            node: NodeId::from_u128(1),
                            max_frame: MAX_FRAME,
                            secret: [3; 32],
                        },
                        limits: Limits::default(),
                        conns: BTreeMap::new(),
                        authenticated: 0,
                        global: Arc::new(global()),
                        log: Arc::new(crate::NoLog),
                    },
                    principals,
                    received: BTreeMap::new(),
                };
                for conn in [OPERATOR, DRIVER, OBSERVER] {
                    kit.connect(conn, conn, 1);
                }
                kit
            }

            /// An authenticated connection `conn` of `who` at credential epoch `epoch`.
            fn connect(&mut self, conn: u64, who: u64, epoch: u64) {
                let (out, received) = amsc::unbounded_channel();
                let shared = Arc::new(Shared {
                    authenticated: AtomicBool::new(true),
                    counts_unauthenticated: AtomicBool::new(false),
                    max_frame: AtomicU32::new(MAX_FRAME),
                    in_flight: Mutex::new(BTreeSet::new()),
                    partial: AtomicBool::new(false),
                    preauth_pending: AtomicBool::new(false),
                    out,
                    out_bytes: AtomicUsize::new(0),
                    closing: watch::Sender::new(false),
                    observer: Mutex::new(None),
                });
                let mut connection = Connection::authenticated(self.principals[&who].clone())
                    .with_id(ConnectionId(conn));
                connection.set_credential_epoch(epoch);
                let state = ConnState {
                    conn: connection,
                    shared,
                    left: false,
                    pays: payer(&self.principals[&who]),
                    since: 0,
                    asked: false,
                };
                lock(&self.engine.global.places).open(state.place(conn));
                self.engine.conns.insert(conn, state);
                self.engine.authenticated = self.engine.authenticated.saturating_add(1);
                self.received.insert(conn, received);
            }
        }

        impl Kit {
            fn rotate(&mut self, who: u64) {
                let id = self.principals[&who].principal;
                let random = SeededRandom::new(who);
                rotate_principal(self.engine.service.store_mut(), &random, &id, AT).unwrap();
            }

            fn revoke(&mut self, who: u64) {
                let id = self.principals[&who].principal;
                revoke_principal(self.engine.service.store_mut(), &id, AT).unwrap();
            }

            /// Routes one event of each kind, the lifecycle hint to connection `hinted`.
            fn route_all(&mut self, hinted: u64) {
                self.route_marked(hinted, false);
            }

            fn route_marked(&mut self, hinted: u64, stranded: bool) {
                let driver = self.principals[&DRIVER].driver_id().unwrap();
                let mut params: swarm_kernel_proto::wire::MessageStateParams =
                    serde_json::from_value(serde_json::json!({
                    "message_id": {"swarm_id": SWARM,
                        "origin_node": "node_0123456789ABCDEFGHJKMNPQRS", "origin_seq": 1},
                    "delivery_id": "dlv_0123456789ABCDEFGHJKMNPQRS",
                    "state": "queued", "outcome_unknown": false}))
                    .unwrap();
                params.stranded = stranded;
                self.engine.route(&[
                    Event::DeliveryAvailable { driver },
                    Event::LifecycleAvailable {
                        connection: ConnectionId(hinted),
                    },
                    Event::MessageState {
                        swarm: SWARM.parse().unwrap(),
                        driver: Some(driver),
                        params,
                    },
                ]);
            }

            /// What `conn` was sent since the last call: event names, error codes and
            /// `closed`.
            fn take(&mut self, conn: u64) -> Vec<String> {
                let received = self.received.get_mut(&conn).unwrap();
                let mut out = Vec::new();
                while let Ok(item) = received.try_recv() {
                    out.push(match item {
                        Out::Close => "closed".to_owned(),
                        Out::Frame(bytes) => {
                            let v: serde_json::Value =
                                serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                            let name = v.get("event").unwrap_or(&v["error"]["code"]);
                            name.as_str().unwrap().to_owned()
                        }
                    });
                }
                out
            }
        }

        fn events_of(who: u64) -> &'static [&'static str] {
            match who {
                OPERATOR => &["message.state"],
                DRIVER => &["delivery.available", "lifecycle.available", "message.state"],
                _ => &[],
            }
        }

        #[derive(Default)]
        struct Lines(std::sync::Mutex<Vec<String>>);

        impl Log for Lines {
            fn info(&self, _: &str) {}
            fn warn(&self, line: &str) {
                self.0.lock().unwrap().push(line.to_owned());
            }
        }

        const SESSION: &str = "sess_0123456789ABCDEFGHJKMNPQRS";

        /// One Swarm with two members, to which the driver is attached.
        fn one_swarm() -> Harness<MemoryStore> {
            use swarm_kernel_testkit::vectors::authority_harness;
            let op = "op_0123456789ABCDEFGHJKMNPQRS";
            let drv = "drv_0123456789ABCDEFGHJKMNPQRS";
            let mut h = authority_harness::<MemoryStore>(&serde_json::json!({
                "policy": {"format": 2,
                    "roles": [{"role_id": "w", "grants": [
                        {"capability": "team.message", "scope": "*"}]}],
                    "members": [{"member_id": "lead", "role_id": "w"},
                        {"member_id": "bob", "role_id": "w"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "principals": {
                    "op": {"kind": "operator", "id": op, "scopes": [SWARM]},
                    "other": {"kind": "operator", "id": "op_1123456789ABCDEFGHJKMNPQRS",
                        "scopes": []},
                    "drv": {"kind": "driver", "id": drv, "operator": op, "scopes": [SWARM],
                        "capabilities": ["lifecycle"]},
                    "obs": {"kind": "observer", "id": "obs_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": [SWARM]}},
                "authority": {SWARM: {"authority": "kernel", "native_mode": "off",
                    "mode_revision": 1}},
                "sessions": [{"session_id": SESSION, "member_id": "lead", "driver_id": drv,
                    "epoch": 1}, {"session_id": "sess_1123456789ABCDEFGHJKMNPQRS",
                    "member_id": "bob", "driver_id": drv, "epoch": 1,
                    "binding": {"kind": "paseo", "handle": "bob"}}]}))
            .unwrap();
            let mut driver = h.caller("drv").unwrap();
            driver.connection = Some(ConnectionId(DRIVER));
            let attach = serde_json::json!({"swarm_id": SWARM, "worker_generation": 1,
                "binding_kinds": ["paseo"], "operation_id": "attach"});
            assert!(h.call(&driver, "driver.attach", &attach).ok().is_some());
            h
        }

        /// By the verifier: a driver loses the answer to `session.credential.issue`, logs in again
        /// and revokes by session, as SPEC §15.3 says. The credential that the kernel had already
        /// been asked for does not come to life afterwards.
        #[test]
        fn a_revocation_after_a_lost_answer_leaves_no_credential() {
            for (used, late) in [(0, 1), (3, 0), (3, 1)] {
                let mut kit = Kit::over(one_swarm());
                for id in 80..80 + used {
                    kit.waits(DRIVER, id, "swarm.list", &serde_json::json!({}));
                }
                kit.rounds();
                let session = serde_json::json!({"session_id": SESSION, "epoch": 1});
                let issue = serde_json::json!({"swarm_id": SWARM, "session": session,
                    "ttl_ms": 3_600_000});
                kit.waits(DRIVER, 1, "session.credential.issue", &issue);
                kit.connect(7, DRIVER, 1);
                let revoke = serde_json::json!({"swarm_id": SWARM, "session": session});
                kit.waits(7, 1, "session.credential.revoke", &revoke);
                for _ in 0..late {
                    kit.engine.turn();
                }
                kit.engine.closed(DRIVER);
                kit.rounds();
                assert_eq!(kit.answer(7).as_deref(), Some("ok"), "{used} {late}");
                // A second revocation finds nothing that is still alive.
                kit.waits(7, 2, "session.credential.revoke", &revoke);
                kit.rounds();
                let Ok(Out::Frame(bytes)) = kit.received.get_mut(&7).unwrap().try_recv() else {
                    panic!("no answer");
                };
                let again = String::from_utf8_lossy(&bytes).into_owned();
                assert!(again.contains("\"revoked\":[]"), "{used} {late}: {again}");
            }
        }

        /// SPEC §15.9: a stranded message is marked, and nobody gets the mark as `false`.
        #[test]
        fn the_stranded_mark_is_sent_only_when_it_is_set() {
            for stranded in [false, true] {
                let mut kit = Kit::new();
                kit.route_marked(DRIVER, stranded);
                for conn in [OPERATOR, DRIVER] {
                    let mut states = Vec::new();
                    while let Ok(Out::Frame(bytes)) =
                        kit.received.get_mut(&conn).unwrap().try_recv()
                    {
                        let v: serde_json::Value =
                            serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                        if v["event"] == "message.state" {
                            states.push(v["params"].clone());
                        }
                    }
                    assert_eq!(states.len(), 1, "{conn}");
                    let mark = states[0].get("stranded");
                    let want = stranded.then_some(&serde_json::Value::Bool(true));
                    assert_eq!(mark, want, "{conn} {stranded}");
                    assert_eq!(states[0]["state"], "queued");
                }
            }
        }

        /// SPEC §15.11 "A damaged Swarm": the tick that marks a Swarm logs it, once, and
        /// does not leave the line to the next request.
        #[test]
        fn the_timer_logs_a_mark_at_once() {
            use swarm_kernel_core::traits::{AuthorityStore, PolicyRecord, WallMs};
            let mut kit = Kit::new();
            let lines = Arc::new(Lines::default());
            kit.engine.log = lines.clone();
            let swarm: SwarmId = SWARM.parse().unwrap();
            let store = kit.engine.service.store_mut();
            let mut record = store.authority(&swarm).unwrap().unwrap();
            record.authority = swarm_kernel_core::authority::Authority::Kernel;
            record.ext.mode_revision = 1;
            store.seed_authority(record);
            let policy = PolicyRecord {
                swarm,
                revision: 1,
                digest: String::new(),
                policy_digest: String::new(),
                policy: b"secret{".to_vec(),
                committed_at: WallMs(1),
            };
            FixtureStore::seed_policy(store, policy).unwrap();
            for _ in 0..3 {
                kit.engine.tick();
            }
            let lines = lines.0.lock().unwrap().clone();
            assert_eq!(lines.len(), 1, "{lines:?}");
            let start = format!("timer: swarm {SWARM}: a stored policy row is damaged");
            assert!(lines.iter().all(|l| l.starts_with(&start)), "{lines:?}");
            assert!(!lines.iter().any(|l| l.contains("secret")), "{lines:?}");
        }

        /// A service whose start fails takes no connection (SPEC §15.11).
        #[test]
        fn a_service_that_cannot_start_serves_nobody() {
            let faults = Arc::new(Failpoints::new());
            let store = MemoryStore::new(faults.clone());
            let kit = Kit::new();
            let service = Service::new(
                store,
                Arc::new(ManualClock::new(swarm_kernel_core::traits::WallMs(1))),
                Arc::new(SeededRandom::new(1)),
                faults.clone(),
                *kit.engine.service.config(),
            )
            .unwrap();
            faults.arm("store.read", 1);
            let path = std::env::temp_dir().join(format!("skt-start-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let served = runtime.block_on(async {
                let listener = UnixListener::bind(&path).unwrap();
                // Without the start it would serve, stop at once and report no error.
                let stopped = std::future::ready(());
                let log = Arc::new(crate::NoLog);
                let limits = Limits::default();
                serve(listener, service, kit.engine.hello, limits, 0, stopped, log).await
            });
            let _ = std::fs::remove_file(&path);
            assert!(served.is_err());
        }

        /// While the timer has much to do, each waiting request runs after one slice of it. The
        /// clock stands still, so a slice ends after 64 messages.
        #[test]
        fn a_request_waits_for_one_slice_of_the_timer() {
            let mut h = one_swarm();
            let mut driver = h.caller("drv").unwrap();
            driver.connection = Some(ConnectionId(DRIVER));
            for n in 0..200 {
                let r = h.call(
                    &driver,
                    "message.send",
                    &serde_json::json!({"swarm_id": SWARM, "to": "bob", "thread_id": "t",
                        "from": {"session_id": SESSION, "epoch": 1}, "summary": "s", "body": "b",
                        "idempotency_key": format!("m{n}")}),
                );
                assert!(r.ok().is_some(), "{r:?}");
            }
            h.clock.advance(31 * 60_000);
            let mut kit = Kit::over(h);
            kit.engine.limits.tick_interval = std::time::Duration::ZERO;
            let mut answers = kit.received.remove(&OPERATOR).unwrap();
            let (tx, rx) = mpsc::channel();
            for n in 0..5 {
                let frame = serde_json::json!({"id": n + 1, "method": "swarm.status",
                    "params": {"swarm_id": SWARM}});
                kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                tx.send(ToService::Frame {
                    conn: OPERATOR,
                    payload: serde_json::to_vec(&frame).unwrap(),
                    id: None,
                })
                .unwrap();
            }
            drop(tx);
            run_engine(kit.engine, rx);
            let mut waiting = Vec::new();
            while let Ok(Out::Frame(bytes)) = answers.try_recv() {
                let v: serde_json::Value = serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                if v.get("id").is_some() {
                    let members = v["result"]["members"].as_array().unwrap();
                    waiting.push(
                        members
                            .iter()
                            .filter_map(|m| m["queued_in"].as_u64())
                            .sum::<u64>(),
                    );
                }
            }
            assert_eq!(waiting, [200, 136, 72, 8, 0]);
        }

        /// A driver went away with a lease. Whoever could see that waits until it has lapsed,
        /// and so does what comes behind on the same connection. Nobody else waits.
        #[test]
        fn a_request_that_could_see_an_open_lease_waits() {
            const OTHER: u64 = 4;
            let status = |id: u64, swarm: &str| {
                serde_json::to_vec(&serde_json::json!({"id": id, "method": "swarm.status",
                    "params": {"swarm_id": swarm}}))
                .unwrap()
            };
            let list = |id: u64| {
                serde_json::to_vec(
                    &serde_json::json!({"id": id, "method": "swarm.list", "params": {}}),
                )
                .unwrap()
            };
            let mut h = one_swarm();
            let mut driver = h.caller("drv").unwrap();
            driver.connection = Some(ConnectionId(DRIVER));
            let message = serde_json::json!({"swarm_id": SWARM, "to": "bob", "thread_id": "t",
                "from": {"session_id": SESSION, "epoch": 1}, "summary": "s", "body": "b",
                "idempotency_key": "m"});
            assert!(h.call(&driver, "message.send", &message).ok().is_some());
            let lease = h.call(&driver, "driver.lease", &serde_json::json!({"max": 1}));
            assert_eq!(lease.ok().unwrap()["leases"].as_array().unwrap().len(), 1);
            let other = h.caller("other").unwrap();
            let mut kit = Kit::over(h);
            kit.principals.insert(OTHER, other);
            kit.connect(OTHER, OTHER, 1);
            let take = |kit: &mut Kit, conn: u64| {
                let received = kit.received.get_mut(&conn).unwrap();
                let mut out = Vec::new();
                while let Ok(Out::Frame(bytes)) = received.try_recv() {
                    let v: serde_json::Value =
                        serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                    out.push(match v["id"].as_u64() {
                        Some(id) => format!("{id} {}", v["error"]["code"].as_str().unwrap_or("")),
                        None => v["event"].as_str().unwrap().to_owned(),
                    });
                }
                out
            };
            let queued = |kit: &Kit| kit.engine.global.queued.load(Ordering::Acquire);
            kit.engine.closed(DRIVER);
            // The second one need not wait for anything but its turn.
            let strange = status(2, "swarm_7123456789ABCDEFGHJKMNPQRS");
            for (conn, id, frame) in [
                (OPERATOR, 1, status(1, SWARM)),
                (OPERATOR, 2, strange),
                (OPERATOR, 3, list(3)),
                (OTHER, 1, list(1)),
            ] {
                kit.engine.frame(conn, frame, Some(id));
            }
            for _ in 0..3 {
                kit.engine.unpark();
            }
            assert_eq!(take(&mut kit, OPERATOR), Vec::<String>::new());
            assert_eq!(take(&mut kit, OTHER), ["1 "], "it does not see the Swarm");
            assert_eq!(queued(&kit), 3);
            kit.engine.settle();
            for _ in 0..3 {
                kit.engine.unpark();
            }
            assert_eq!(
                take(&mut kit, OPERATOR),
                ["message.state", "1 ", "2 not_found", "3 "]
            );
            assert_eq!(queued(&kit), 0);
        }

        /// A driver goes away with leases in three Swarms, and in the fourth one, which it never
        /// had, a lease is over. The pass that ends it runs between the first steps, also while
        /// the leases cannot lapse and requests that touch them come without a pause (SPEC §7.1).
        #[test]
        fn a_pass_runs_while_swarms_are_settled() {
            for fails in [false, true] {
                pass_beside(fails);
            }
        }

        /// Four Swarms with a lease of the driver in each. Its connection [`DRIVER`] has the first
        /// three, `STAYS` the last one.
        fn four_swarms() -> (
            Harness<swarm_kernel_testkit::backend::SqliteStore>,
            Vec<String>,
            Vec<swarm_kernel_core::ids::DeliveryId>,
        ) {
            use swarm_kernel_core::ids::DeliveryId;
            use swarm_kernel_testkit::backend::SqliteStore;
            use swarm_kernel_testkit::vectors::authority_harness;
            let ids: Vec<String> = (1..4)
                .map(|i| format!("swarm_00{i:024}"))
                .chain([SWARM.to_owned()])
                .collect();
            let session = |n: usize, m: usize| format!("sess_00{n:023}{m}");
            let op = "op_0123456789ABCDEFGHJKMNPQRS";
            let drv = "drv_0123456789ABCDEFGHJKMNPQRS";
            let kernel = serde_json::json!({"authority": "kernel", "native_mode": "off", "mode_revision": 1});
            let sessions: Vec<_> = (0..ids.len())
                .flat_map(|n| [(n, 0, "lead"), (n, 1, "bob")])
                .map(|(n, m, member)| {
                    serde_json::json!({"session_id": session(n, m), "member_id": member,
                        "swarm_id": ids[n], "driver_id": drv, "epoch": 1,
                        "binding": {"kind": "paseo", "handle": format!("{member}-{n}")}})
                })
                .collect();
            let mut h = authority_harness::<SqliteStore>(&serde_json::json!({
                "policy": {"format": 2,
                    "roles": [{"role_id": "w", "grants": [
                        {"capability": "team.message", "scope": "*"}]}],
                    "members": [{"member_id": "lead", "role_id": "w"},
                        {"member_id": "bob", "role_id": "w"}],
                    "concurrency": {"pools": {}, "expiry_minutes": 30}},
                "principals": {
                    "op": {"kind": "operator", "id": op, "scopes": ids},
                    "drv": {"kind": "driver", "id": drv, "operator": op, "scopes": ids,
                        "capabilities": ["ack"]},
                    "second": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": ids, "capabilities": ["ack"]},
                    "obs": {"kind": "observer", "id": "obs_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": ids}},
                "authority": ids.iter().map(|id| (id.clone(), kernel.clone()))
                    .collect::<serde_json::Map<_, _>>(),
                "sessions": sessions}))
            .unwrap();
            let policies = format!(
                "INSERT INTO policies SELECT s.swarm_id, p.revision, p.digest, p.policy_digest,
                     p.policy, p.committed_at, p.committed_by
                 FROM swarms s JOIN policies p ON p.swarm_id = '{SWARM}'
                 WHERE s.swarm_id != '{SWARM}'"
            );
            let store = h.service.store_mut();
            assert_eq!(store.change_silently(&policies), Ok(3));
            let mut driver = h.caller("drv").unwrap();
            let mut leases: Vec<DeliveryId> = Vec::new();
            for (n, swarm) in ids.iter().enumerate() {
                driver.connection = Some(ConnectionId(if n == 3 { STAYS } else { DRIVER }));
                for (method, p) in [
                    (
                        "driver.attach",
                        serde_json::json!({"swarm_id": swarm, "worker_generation": 1,
                        "binding_kinds": ["paseo"], "operation_id": format!("att{n}")}),
                    ),
                    (
                        "message.send",
                        serde_json::json!({"swarm_id": swarm, "to": "bob",
                        "from": {"session_id": session(n, 0), "epoch": 1}, "thread_id": "t",
                        "summary": "s", "body": "b", "idempotency_key": "m"}),
                    ),
                    ("driver.lease", serde_json::json!({"max": 1})),
                ] {
                    let r = h.call(&driver, method, &p);
                    let ok = r.ok().unwrap_or_else(|| panic!("{method} {:?}", r.result));
                    if let Some(lease) = ok.get("leases").and_then(|l| l.get(0)) {
                        leases.push(lease["delivery_id"].as_str().unwrap().parse().unwrap());
                    }
                }
            }
            (h, ids, leases)
        }

        fn pass_beside(fails: bool) {
            use swarm_kernel_core::delivery::DeliveryState;
            use swarm_kernel_testkit::backend::SqliteStore;
            let (mut h, _, leases) = four_swarms();
            let held = |s: &Service<SqliteStore>| {
                let state = |id| s.delivery_status(id).unwrap().unwrap().state;
                leases
                    .iter()
                    .map(|id| state(id) == DeliveryState::Dispatching)
                    .collect::<Vec<_>>()
            };
            assert_eq!(held(&h.service), [true; 4]);
            // Every write to a delivery of the first three fails.
            let full = format!(
                "CREATE TRIGGER fails BEFORE UPDATE ON deliveries WHEN OLD.swarm != '{SWARM}'
                 BEGIN SELECT RAISE(ABORT, 'full'); END"
            );
            if fails {
                h.service.store_mut().change_silently(&full).unwrap();
            }
            h.clock.advance(10 * 60_000);
            let mut kit = Kit::over(h);
            let mut received = kit.received.remove(&OPERATOR).unwrap();
            let lines = Arc::new(Lines::default());
            kit.engine.log = lines.clone();
            kit.engine.limits.tick_interval = std::time::Duration::ZERO;
            let (tx, rx) = mpsc::channel();
            assert!(tx.send(ToService::Closed { conn: DRIVER }).is_ok());
            for id in 1..=300_u64 {
                let frame = serde_json::json!({"id": id, "method": "swarm.list", "params": {}});
                kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                let payload = serde_json::to_vec(&frame).unwrap();
                let frame = ToService::Frame {
                    conn: OPERATOR,
                    payload,
                    id: Some(id),
                };
                assert!(tx.send(frame).is_ok());
            }
            drop(tx);
            let report = run_engine(kit.engine, rx);
            assert_eq!(held(&report.service), [fails, fails, fails, false]);
            let (mut answers, mut ends) = (0, Vec::new());
            while let Ok(Out::Frame(bytes)) = received.try_recv() {
                let v: serde_json::Value = serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                if v.get("id").is_some() {
                    assert_eq!(v.get("error").is_some(), fails, "{v}");
                    answers = u32::saturating_add(answers, 1);
                } else if v["event"] == "message.state" {
                    ends.push(v["params"]["message_id"]["swarm_id"] == SWARM);
                }
            }
            assert!(answers > 200, "{answers}");
            // Right behind the first step. The clock of the kernel stands still, so what failed
            // is tried once.
            let tries = lines.0.lock().unwrap().len();
            if fails {
                assert_eq!((ends, tries), (vec![true], 3));
            } else {
                assert_eq!((ends, tries), (vec![false, true, false, false], 0));
            }
        }

        const THREE: [&str; 3] = [
            "swarm_00000000000000000000000001",
            "swarm_00000000000000000000000002",
            "swarm_00000000000000000000000003",
        ];

        /// Three Swarms without members, and a driver with none of them.
        fn three_swarms() -> Kit {
            use swarm_kernel_testkit::vectors::authority_harness;
            let op = "op_0123456789ABCDEFGHJKMNPQRS";
            let kernel = serde_json::json!({"authority": "kernel", "native_mode": "off",
                "mode_revision": 1});
            let h = authority_harness::<MemoryStore>(&serde_json::json!({
                "principals": {
                    "op": {"kind": "operator", "id": op, "scopes": THREE},
                    "drv": {"kind": "driver", "id": "drv_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": THREE, "capabilities": ["ack"]},
                    "far": {"kind": "driver", "id": "drv_1123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": [], "capabilities": ["ack"]},
                    "obs": {"kind": "observer", "id": "obs_0123456789ABCDEFGHJKMNPQRS",
                        "operator": op, "scopes": THREE}},
                "authority": {THREE[0]: kernel, THREE[1]: kernel, THREE[2]: kernel}}))
            .unwrap();
            let far = h.caller("far").unwrap();
            let mut kit = Kit::over(h);
            kit.principals.insert(FAR, far);
            kit.connect(FAR, FAR, 1);
            kit
        }

        /// The driver that has none of the Swarms.
        const FAR: u64 = 5;

        impl<S: Store + FixtureStore> Kit<S> {
            /// `method` on a new connection of `who`.
            fn ask(&mut self, conn: u64, who: u64, method: &str, params: serde_json::Value) {
                self.connect(conn, who, 1);
                let frame = serde_json::json!({"id": conn, "method": method, "params": params});
                let frame = serde_json::to_vec(&frame).unwrap();
                self.engine.frame(conn, frame, Some(conn));
            }

            fn attach(&mut self, conn: u64, who: u64, swarm: &str) {
                let p = serde_json::json!({"swarm_id": swarm, "worker_generation": 1,
                    "binding_kinds": ["paseo"], "operation_id": format!("a{conn}")});
                self.ask(conn, who, "driver.attach", p);
            }

            /// The code of the answer on `conn` since the last look, or `ok`.
            fn answer(&mut self, conn: u64) -> Option<String> {
                let received = self.received.get_mut(&conn).unwrap();
                while let Ok(Out::Frame(bytes)) = received.try_recv() {
                    let v: serde_json::Value =
                        serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                    if v.get("id").is_some() {
                        return Some(v["error"]["code"].as_str().unwrap_or("ok").to_owned());
                    }
                }
                None
            }

            /// As the service thread does it, without the timer.
            fn turn(&mut self) {
                self.engine.settle();
                self.engine.unpark();
            }
        }

        /// A driver attaches on a new connection before it closes the last one, so that one of its
        /// Swarms is always open. A request that needs all of them settled gets its answer after a
        /// few turns nevertheless (SPEC §7.1).
        #[test]
        fn a_driver_that_comes_and_goes_holds_up_nobody() {
            comes_and_goes(|conn| THREE[usize::try_from(conn % 2).unwrap()], 2);
        }

        /// The same with two Swarms that were not open when the request came.
        #[test]
        fn a_swarm_that_opens_later_holds_up_a_request_only_once() {
            let swarm = |conn: u64| match conn {
                100 => THREE[0],
                _ => THREE[usize::try_from(conn % 2 + 1).unwrap()],
            };
            comes_and_goes(swarm, 3);
        }

        /// The driver has `first` connections, the first of them with the number 100, and
        /// `swarm` says to which Swarm each one attaches.
        fn comes_and_goes(swarm: impl Fn(u64) -> &'static str, first: u64) {
            let mut kit = three_swarms();
            for conn in (100..).take(usize::try_from(first).unwrap()) {
                kit.attach(conn, DRIVER, swarm(conn));
                assert_eq!(kit.answer(conn).as_deref(), Some("ok"));
            }
            kit.engine.closed(100);
            kit.ask(6, OPERATOR, "swarm.list", serde_json::json!({}));
            let mut answered = None;
            for turn in 1..=50_u64 {
                // This one closes before the Swarm of the last one is settled.
                let conn = turn.saturating_add(100);
                if kit.engine.conns.contains_key(&conn) {
                    kit.engine.closed(conn);
                }
                kit.turn();
                if let Some(code) = kit.answer(6) {
                    assert_eq!(code, "ok");
                    answered = Some(turn);
                    break;
                }
                // To the Swarm that is settled now.
                let next = conn.saturating_add(1);
                if !kit.engine.conns.contains_key(&next) {
                    kit.attach(next, DRIVER, swarm(next));
                }
            }
            assert!(answered.is_some_and(|t| t <= 4), "{answered:?}");
        }

        /// An attach that waits for an older request comes right behind it, whatever else is
        /// asked. A driver that may not see the Swarm does not wait at all.
        #[test]
        fn an_attach_waits_only_for_older_requests() {
            let mut kit = three_swarms();
            for (conn, swarm) in [(100, THREE[0]), (101, THREE[1])] {
                kit.attach(conn, DRIVER, swarm);
                kit.engine.closed(conn);
            }
            kit.ask(6, OPERATOR, "swarm.list", serde_json::json!({}));
            kit.engine.settle();
            // The first Swarm is settled, and only the older request keeps the driver out.
            kit.attach(102, DRIVER, THREE[0]);
            kit.attach(103, FAR, THREE[0]);
            kit.attach(104, DRIVER, THREE[1]);
            assert_eq!(kit.answer(103).as_deref(), Some("not_found"));
            for conn in 10..20 {
                kit.ask(conn, OPERATOR, "swarm.list", serde_json::json!({}));
            }
            kit.engine.unpark();
            assert_eq!(kit.answer(102), None);
            for conn in [6, 102, 104] {
                assert_eq!(kit.answer(conn), None);
                kit.turn();
                assert_eq!(kit.answer(conn).as_deref(), Some("ok"), "{conn}");
            }
            for _ in 10..20 {
                kit.turn();
            }
            assert!((10..20).all(|c| kit.answer(c).as_deref() == Some("ok")));
            assert!(kit.engine.parked.is_empty());
        }

        fn request(id: u64, method: &str, params: &serde_json::Value) -> Vec<u8> {
            serde_json::to_vec(&serde_json::json!({"id": id, "method": method, "params": params}))
                .unwrap()
        }

        impl<S: Store + FixtureStore> Kit<S> {
            /// A request arrives and waits for its turn.
            fn waits(&mut self, conn: u64, id: u64, method: &str, params: &serde_json::Value) {
                // As the reader does it: a login has no place.
                let state = self.engine.conns.get(&conn);
                if state.is_some_and(|c| c.shared.authenticated.load(Ordering::Acquire)) {
                    lock(&self.engine.global.places).take(conn, ONE);
                }
                self.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                let payload = request(id, method, params);
                let Ok(Envelope::Request { method, params, .. }) = envelope::decode(&payload)
                else {
                    panic!("no request");
                };
                self.engine.arrives_in_order(
                    conn,
                    payload,
                    Some(id),
                    request_order(method, params),
                );
            }

            /// Without the timer.
            fn rounds(&mut self) {
                self.engine.limits.tick_interval = Duration::from_secs(3_600);
                let mut beat = Beat::new();
                for _ in 0..200 {
                    self.engine.round(&mut beat);
                }
                assert_eq!(self.engine.global.queued.load(Ordering::Acquire), 0);
            }
        }

        /// By the verifier: an operator loses the answer to a request that the kernel has read, logs
        /// in again and asks whether it was carried out. `absent` must not be followed by its effect
        /// (SPEC §14.2, `operation.lookup`).
        #[test]
        fn a_lookup_after_a_lost_answer_is_final() {
            for (used, late) in [(0, 1), (3, 0), (3, 1)] {
                let mut kit = Kit::over(one_swarm());
                for id in 80..80 + used {
                    kit.waits(OPERATOR, id, "swarm.list", &serde_json::json!({}));
                }
                kit.rounds();
                let stop = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                    "operation_id": "stop"});
                kit.waits(OPERATOR, 1, "member.terminate", &stop);
                kit.connect(7, OPERATOR, 1);
                let ask = serde_json::json!({"method": "member.terminate", "operation_id": "stop"});
                kit.waits(7, 1, "operation.lookup", &ask);
                for _ in 0..late {
                    kit.engine.turn();
                }
                kit.engine.closed(OPERATOR);
                kit.rounds();
                let mut answers = kit.received.remove(&7).unwrap();
                let Ok(Out::Frame(bytes)) = answers.try_recv() else {
                    panic!("no answer");
                };
                let first = String::from_utf8_lossy(&bytes).into_owned();
                kit.connect(8, OPERATOR, 1);
                kit.waits(8, 1, "operation.lookup", &ask);
                kit.rounds();
                let mut answers = kit.received.remove(&8).unwrap();
                let Ok(Out::Frame(bytes)) = answers.try_recv() else {
                    panic!("no answer");
                };
                let later = String::from_utf8_lossy(&bytes).into_owned();
                assert!(later.contains("committed"), "{used} {late}: {later}");
                assert!(first.contains("committed"), "{used} {late}: {first}");
            }
        }

        /// SPEC §8: what the kernel had read before a connection closed is carried out. So a report
        /// finds its lease, also when the driver has a new connection and attaches there at once,
        /// when the report waits behind a request that is parked, and beside a busy operator.
        #[test]
        fn a_report_before_the_close_finds_its_lease() {
            use swarm_kernel_core::delivery::DeliveryState as State;
            use swarm_kernel_core::traits::OutboxStore as _;
            for case in 0..16_u32 {
                let [again, parked, busy, late] = [1, 2, 4, 8].map(|bit| case & bit != 0);
                let (h, ids, leases) = four_swarms();
                let mut kit = Kit::over(h);
                kit.connect(STAYS, DRIVER, 1);
                // This connection has used more time than a new one.
                for id in 80..83 {
                    kit.waits(DRIVER, id, "swarm.list", &serde_json::json!({}));
                }
                kit.rounds();
                if busy {
                    for id in 1..=20 {
                        kit.waits(OPERATOR, id, "swarm.list", &serde_json::json!({}));
                    }
                }
                if parked {
                    // It waits until the Swarm of the other connection is settled.
                    kit.engine.closed(STAYS);
                    kit.waits(DRIVER, 1, "driver.lease", &serde_json::json!({"max": 1}));
                    while kit.engine.parked.iter().all(|(c, _)| *c != DRIVER) {
                        assert!(kit.engine.turn(), "{case}");
                    }
                }
                let report = serde_json::json!({"delivery_id": leases[0].to_string(), "lease_epoch": 1,
                    "outcome": {"kind": "handed_off"}});
                kit.waits(DRIVER, 2, "driver.report", &report);
                if late {
                    kit.engine.turn();
                }
                kit.engine.closed(DRIVER);
                if again {
                    kit.connect(7, DRIVER, 1);
                    let attach = serde_json::json!({"swarm_id": ids[0], "worker_generation": 2,
                        "binding_kinds": ["paseo"], "operation_id": "again"});
                    kit.waits(7, 1, "driver.attach", &attach);
                }
                kit.rounds();
                assert!(!kit.engine.conns.contains_key(&DRIVER), "{case}");
                if again {
                    assert_eq!(kit.answer(7).as_deref(), Some("ok"), "{case}");
                }
                let store = kit.engine.service.store();
                let states: Vec<_> = (leases.iter().take(3))
                    .map(|id| store.delivery(id).unwrap().unwrap().status.state)
                    .collect();
                // The others were leased only, and that ends with the connection.
                assert_eq!(
                    states,
                    [State::HandedOff, State::Uncertain, State::Uncertain],
                    "{case}"
                );
            }
        }

        /// One driver with up to four connections attaches, asks for an operation, reports, leases
        /// and closes in a random order, beside an operator. No attach and no look-up runs while
        /// something older of the driver waits, also when that is parked, or when another of them
        /// waits too. So nothing that a look-up calls `absent` runs later. And everything ends.
        #[test]
        #[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
        fn no_attach_and_no_lookup_runs_before_something_older() {
            fn waits<S: Store>(e: &Engine<S>) -> BTreeSet<u64> {
                let parked = e.parked.iter().map(|(_, p)| match p {
                    Parked::Request { id, .. } => *id,
                    Parked::Frame { id, .. } => id.unwrap(),
                });
                parked.chain(e.turns.all().map(|w| w.id.unwrap())).collect()
            }
            // How often one had to wait for a parked one, for a full connection, for another one
            // that waits too.
            let mut met = [0; 3];
            for seed in 1..=5_u64 {
                let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                let mut r = |n: u64| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 11) % n
                };
                let (h, ids, leases) = four_swarms();
                let mut kit = Kit::over(h);
                kit.connect(STAYS, DRIVER, 1);
                kit.engine.limits.tick_interval = Duration::ZERO;
                let (mut beat, mut last, mut next) = (Beat::new(), 0, 100);
                let mut open = vec![DRIVER, STAYS];
                // Every request of the driver, and whether it has to come behind the older ones.
                let mut mine: BTreeMap<u64, bool> = BTreeMap::new();
                for step in 0..700 {
                    let conn = open.get(usize::try_from(r(4)).unwrap()).copied();
                    let mut asks = Vec::new();
                    match (if step < 300 { r(15) } else { 13 }, conn) {
                        (0 | 1, None) => {
                            next += 1;
                            kit.connect(next, DRIVER, 1);
                            open.push(next);
                        }
                        (0, Some(conn)) => {
                            kit.engine.closed(conn);
                            open.retain(|c| *c != conn);
                        }
                        (2 | 3, Some(conn)) => {
                            let swarm = &ids[usize::try_from(r(4)).unwrap()];
                            asks.push((
                                conn,
                                "driver.attach",
                                serde_json::json!({
                                "swarm_id": swarm, "worker_generation": step + 2,
                                "binding_kinds": ["paseo"], "operation_id": format!("o{step}")}),
                            ));
                        }
                        (4, Some(conn)) => {
                            asks.push((conn, "driver.lease", serde_json::json!({"max": 1})));
                        }
                        (5, Some(conn)) => {
                            let lease = leases[usize::try_from(r(4)).unwrap()].to_string();
                            asks.push((
                                conn,
                                "driver.report",
                                serde_json::json!({
                                "delivery_id": lease, "lease_epoch": 1,
                                "outcome": {"kind": "handed_off"}}),
                            ));
                        }
                        (6, Some(conn)) if r(6) == 0 => {
                            let list = (conn, "swarm.list", serde_json::json!({}));
                            asks.extend(std::iter::repeat_n(list, 64));
                        }
                        (14, Some(conn)) => {
                            asks.push((
                                conn,
                                "operation.lookup",
                                serde_json::json!({
                                "method": "driver.attach",
                                "operation_id": format!("o{}", r(300))}),
                            ));
                        }
                        (7, _) => asks.push((OPERATOR, "swarm.list", serde_json::json!({}))),
                        (what, _) => {
                            let before = waits(&kit.engine);
                            if what < 11 {
                                kit.engine.turn();
                            } else {
                                kit.engine.round(&mut beat);
                            }
                            let now = waits(&kit.engine);
                            for ran in before
                                .difference(&now)
                                .filter(|id| mine.get(id) == Some(&true))
                            {
                                let older = now.range(..ran).find(|id| mine.contains_key(id));
                                assert_eq!(older, None, "seed {seed}, step {step}: {ran}");
                            }
                            for (n, attach) in now
                                .iter()
                                .filter(|id| mine.get(id) == Some(&true))
                                .enumerate()
                            {
                                let parked = (kit.engine.parked.iter()).any(|(_, p)| {
                                    matches!(p, Parked::Request { id, .. } if id < attach && mine.contains_key(id))
                                });
                                met[0] += u64::from(parked);
                                met[1] += u64::from(now.range(..attach).count() > 60);
                                met[2] += u64::from(n > 0);
                            }
                        }
                    }
                    for (conn, method, params) in asks {
                        last += 1;
                        if conn != OPERATOR {
                            mine.insert(
                                last,
                                matches!(method, "driver.attach" | "operation.lookup"),
                            );
                        }
                        kit.waits(conn, last, method, &params);
                    }
                }
                assert_eq!(waits(&kit.engine), BTreeSet::new(), "seed {seed}");
            }
            assert!(met.iter().all(|n| *n > 10), "{met:?}");
        }

        /// Only an attach waits for older requests. Everything else of a driver goes round between its
        /// connections.
        #[test]
        fn other_requests_of_a_driver_take_turns() {
            let mut kit = Kit::over(one_swarm());
            kit.connect(7, DRIVER, 1);
            let list = serde_json::json!({});
            for id in 1..=8 {
                kit.waits(DRIVER, id, "swarm.list", &list);
            }
            kit.waits(7, 1, "swarm.list", &list);
            for _ in 0..3 {
                kit.engine.turn();
            }
            assert_eq!(kit.answer(7).as_deref(), Some("ok"));
        }

        /// The same while the report waits behind a parked request, and the end of its connection is
        /// seen only when all of them have run.
        #[test]
        fn a_parked_report_comes_before_an_attach_too() {
            use swarm_kernel_core::delivery::DeliveryState as State;
            use swarm_kernel_core::traits::OutboxStore as _;
            let (h, ids, leases) = four_swarms();
            let mut kit = Kit::over(h);
            kit.connect(STAYS, DRIVER, 1);
            // `driver.lease` waits until the Swarm of the other connection is settled.
            kit.engine.closed(STAYS);
            kit.waits(DRIVER, 1, "driver.lease", &serde_json::json!({"max": 1}));
            while kit.engine.parked.is_empty() {
                assert!(kit.engine.turn());
            }
            let report = serde_json::json!({"delivery_id": leases[0].to_string(), "lease_epoch": 1,
                "outcome": {"kind": "handed_off"}});
            kit.waits(DRIVER, 2, "driver.report", &report);
            kit.connect(7, DRIVER, 1);
            let attach = serde_json::json!({"swarm_id": ids[0], "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "again"});
            kit.waits(7, 1, "driver.attach", &attach);
            while kit.engine.turn() {}
            assert_eq!(kit.engine.parked.len(), 3);
            kit.rounds();
            kit.engine.closed(DRIVER);
            kit.rounds();
            assert_eq!(kit.answer(7).as_deref(), Some("ok"));
            let d = kit.engine.service.store().delivery(&leases[0]);
            assert_eq!(d.unwrap().unwrap().status.state, State::HandedOff);
        }

        /// By the verifier: the driver reports, closes, and attaches on a connection that is
        /// ready. The task that reads the old connection sees its end only after the kernel has
        /// begun with the attach. The report was read long before and still finds its lease.
        #[test]
        fn a_report_finds_its_lease_when_the_end_is_seen_late() {
            use swarm_kernel_core::delivery::DeliveryState as State;
            use swarm_kernel_core::traits::OutboxStore as _;
            for (used, late) in [(0, 0), (3, 0), (0, 1), (3, 1), (3, 2)] {
                let (h, ids, leases) = four_swarms();
                let mut kit = Kit::over(h);
                // This connection has used more time than a new one.
                for id in 80..80 + used {
                    kit.waits(DRIVER, id, "swarm.list", &serde_json::json!({}));
                }
                kit.rounds();
                let report = serde_json::json!({"delivery_id": leases[0].to_string(),
                    "lease_epoch": 1, "outcome": {"kind": "handed_off"}});
                kit.waits(DRIVER, 2, "driver.report", &report);
                kit.connect(7, DRIVER, 1);
                let attach = serde_json::json!({"swarm_id": ids[0], "worker_generation": 2,
                    "binding_kinds": ["paseo"], "operation_id": "again"});
                kit.waits(7, 1, "driver.attach", &attach);
                for _ in 0..late {
                    kit.engine.turn();
                }
                kit.engine.closed(DRIVER);
                kit.rounds();
                assert_eq!(kit.answer(7).as_deref(), Some("ok"), "{used} {late}");
                let store = kit.engine.service.store();
                let d = store.delivery(&leases[0]).unwrap().unwrap();
                assert_eq!(d.status.state, State::HandedOff, "{used} {late}");
            }
        }

        /// Two drivers in turn attach to a Swarm on a new connection and close that one, all the time
        /// and as fast as the kernel reads. So the Swarm is open whenever the timer looks. A message
        /// there still ends within a few passes, and the drivers are always served again.
        #[test]
        fn drivers_that_come_and_go_do_not_stop_the_time() {
            use swarm_kernel_core::delivery::DeliveryState as State;
            use swarm_kernel_core::traits::{Clock as _, OutboxStore as _};
            let (h, ids, leases) = four_swarms();
            let clock = h.clock.clone();
            let second = h.caller("second").unwrap();
            let mut kit = Kit::over(h);
            kit.principals.insert(FAR, second);
            kit.connect(STAYS, DRIVER, 1);
            // This one stays queued until its time is over.
            let send = serde_json::json!({"swarm_id": ids[3], "to": "bob",
                "from": {"session_id": format!("sess_00{:023}0", 3), "epoch": 1},
                "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "late"});
            kit.waits(STAYS, 1, "message.send", &send);
            kit.rounds();
            assert_eq!(kit.answer(STAYS).as_deref(), Some("ok"));
            kit.engine.closed(STAYS);
            clock.advance(31 * 60_000);
            kit.engine.limits.tick_interval = Duration::ZERO;
            let mut beat = Beat::new();
            let (mut ended, mut served) = (None, 0);
            for round in 0..200_u64 {
                let conn = round + 1_000;
                kit.connect(conn, if round % 2 == 0 { DRIVER } else { FAR }, 1);
                let attach = serde_json::json!({"swarm_id": ids[3], "worker_generation": conn,
                    "binding_kinds": ["paseo"], "operation_id": format!("a{conn}")});
                kit.waits(conn, 1, "driver.attach", &attach);
                kit.engine.closed(conn);
                kit.engine.round(&mut beat);
                for conn in 1_000..=conn {
                    served += usize::from(kit.answer(conn).as_deref() == Some("ok"));
                }
                let store = kit.engine.service.store();
                let due = store.deliveries_due(clock.wall()).unwrap();
                let open = due.iter().any(|d| {
                    d.message_id.swarm.to_string() == ids[3] && d.status.state == State::Queued
                });
                if !open && ended.is_none() {
                    ended = Some(round);
                }
            }
            println!("ended {ended:?} served {served}, {} leases", leases.len());
            assert!(ended.is_some_and(|r| r < 40), "{ended:?}");
            assert!(served > 80, "{served}");
        }

        /// A driver that closes one connection waits for no pass, however many have left its Swarms
        /// out, and neither does one that comes back a few times while passes reach the Swarm.
        #[test]
        fn a_driver_that_starts_again_waits_for_no_pass() {
            let (h, ids, _) = four_swarms();
            let mut kit = Kit::over(h);
            let swarm = ids[0].parse().unwrap();
            kit.engine.closed(DRIVER);
            for _ in 0..5 {
                while kit.engine.tick() == Next::GoOn {}
            }
            assert!(!kit.engine.service.awaits_pass(&swarm));
            while kit.engine.service.is_settling() {
                kit.engine.settle();
            }
            for conn in 100..110 {
                kit.attach(conn, DRIVER, &ids[0]);
                kit.turn();
                assert_eq!(kit.answer(conn).as_deref(), Some("ok"), "{conn}");
                kit.engine.closed(conn);
                kit.turn();
                while kit.engine.tick() == Next::GoOn {}
            }
        }

        /// A Swarm that waits for a pass cannot be settled, because the disk is full. The pass that
        /// it is owed comes at once and reaches it all the same: an attach is answered, and the
        /// timer goes back to its usual pauses.
        #[test]
        fn a_swarm_that_cannot_be_settled_holds_up_no_attach() {
            use swarm_kernel_testkit::store::points;
            let (h, ids, _) = four_swarms();
            let faults = h.faults.clone();
            let mut kit = Kit::over(h);
            let swarm = ids[0].parse().unwrap();
            kit.engine.closed(DRIVER);
            while kit.engine.service.is_settling() {
                kit.engine.settle();
            }
            let pass = |kit: &mut Kit<_>| {
                loop {
                    match kit.engine.tick() {
                        Next::GoOn => {}
                        next => break next,
                    }
                }
            };
            assert_eq!(pass(&mut kit), Next::Later);
            for conn in 100..103 {
                assert!(!kit.engine.service.awaits_pass(&swarm), "{conn}");
                while kit.engine.service.is_settling() {
                    kit.engine.settle();
                }
                kit.attach(conn, DRIVER, &ids[0]);
                kit.turn();
                assert_eq!(kit.answer(conn).as_deref(), Some("ok"), "{conn}");
                if conn == 102 {
                    // This one leaves a lease that has to lapse.
                    let send = serde_json::json!({"swarm_id": ids[0], "to": "lead",
                        "from": {"session_id": format!("sess_00{:023}1", 0), "epoch": 1},
                        "thread_id": "t", "summary": "s", "body": "b", "idempotency_key": "l"});
                    for (id, method, params) in [
                        (2, "message.send", send),
                        (3, "driver.lease", serde_json::json!({"max": 1})),
                    ] {
                        kit.waits(conn, id, method, &params);
                        assert!(kit.engine.turn());
                        assert_eq!(kit.answer(conn).as_deref(), Some("ok"), "{method}");
                    }
                }
                kit.engine.closed(conn);
                let next = if conn == 102 {
                    Next::Again
                } else {
                    Next::Later
                };
                assert_eq!(pass(&mut kit), next, "{conn}");
            }
            assert!(kit.engine.service.awaits_pass(&swarm));
            faults.arm(points::APPLY, u32::MAX);
            kit.attach(200, DRIVER, &ids[0]);
            let mut beat = Beat::new();
            beat.next = Next::Again;
            for _ in 0..20 {
                kit.engine.round(&mut beat);
            }
            assert_eq!(kit.answer(200).as_deref(), Some("internal"));
            assert!(!kit.engine.service.awaits_pass(&swarm));
            assert_eq!(beat.next, Next::Later);
        }

        /// Whoever closes a connection pays for what the kernel has to settle after it.
        #[test]
        fn a_closed_connection_costs_its_own_time() {
            let (h, _, _) = four_swarms();
            let mut kit = Kit::over(h);
            kit.connect(STAYS, DRIVER, 1);
            kit.engine.closed(DRIVER);
            kit.rounds();
            for id in 1..=6 {
                for conn in [STAYS, OPERATOR] {
                    kit.waits(conn, id, "swarm.list", &serde_json::json!({}));
                }
            }
            let order: Vec<u64> = (0..12)
                .map(|_| {
                    assert!(kit.engine.turn());
                    let mut both = [STAYS, OPERATOR].into_iter();
                    both.find(|c| kit.answer(*c).is_some()).unwrap()
                })
                .collect();
            // Three Swarms were settled.
            assert_eq!(order[..3], [OPERATOR; 3], "{order:?}");
            assert_eq!(order[4..6], [STAYS, OPERATOR], "{order:?}");
        }

        /// An operator, a driver and the agents of a Swarm want something. Each of the three waits
        /// for one request of each other at most, however many the others have, and in the Swarm
        /// each member for one of each other member.
        #[test]
        fn everybody_waits_for_one_request_of_each_other() {
            let mut h = one_swarm();
            let mut driver = h.caller("drv").unwrap();
            driver.connection = Some(ConnectionId(DRIVER));
            let ids = [SESSION, "sess_1123456789ABCDEFGHJKMNPQRS"].map(|session| {
                let p = serde_json::json!({"swarm_id": SWARM, "ttl_ms": 3_600_000,
                    "session": {"session_id": session, "epoch": 1}});
                let r = h.call(&driver, "session.credential.issue", &p);
                r.ok().unwrap()["credential_id"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            });
            let mut kit = Kit::over(h);
            for (n, (member, id)) in (20..).zip(["lead", "bob"].into_iter().zip(&ids)) {
                let mut agent = Caller::session(id.parse().unwrap(), SWARM.parse().unwrap());
                agent.member = Some(member.parse().unwrap());
                kit.principals.insert(n, agent);
            }
            // The first member has four connections, and the operator eight.
            let many: Vec<u64> = (100..108).chain(200..204).collect();
            for conn in &many {
                let who = if *conn < 200 { OPERATOR } else { 20 };
                kit.connect(*conn, who, 1);
                for id in 1..=60 {
                    kit.waits(*conn, id, "swarm.list", &serde_json::json!({}));
                }
            }
            kit.connect(21, 21, 1);
            // The clock counts, so each request costs the same.
            kit.engine.limits.tick_interval = Duration::from_secs(3_600);
            let mut beat = Beat::new();
            for again in 1..=3 {
                kit.waits(DRIVER, again, "swarm.list", &serde_json::json!({}));
                for n in 0..8 {
                    kit.waits(21, again * 10 + n, "swarm.list", &serde_json::json!({}));
                }
                let mut order = Vec::new();
                for _ in 0..40 {
                    kit.engine.round(&mut beat);
                    for conn in many.iter().copied().chain([DRIVER, 21]) {
                        if kit.answer(conn).is_some() {
                            order.push(conn);
                        }
                    }
                }
                let at = |c: u64| order.iter().position(|o| *o == c).unwrap();
                assert!(at(DRIVER) < 3 && at(21) < 6, "{order:?}");
                // Not only one of the five connections of the Swarm.
                assert_eq!(order.iter().filter(|c| **c == 21).count(), 8, "{order:?}");
                // What the small ones leave, the operator and the Swarm share.
                let operator = order.iter().filter(|c| (100..200).contains(*c)).count();
                assert!((18..=20).contains(&operator), "{operator}: {order:?}");
            }
        }

        /// The disk is full, so three Swarms cannot be settled, and each request that names one
        /// makes the kernel try again. That does not hold up the one that needs all three.
        #[test]
        fn requests_that_try_again_hold_up_nobody() {
            use swarm_kernel_testkit::store::points;
            let (h, ids, _) = four_swarms();
            let (faults, clock) = (h.faults.clone(), h.clock.clone());
            faults.arm(points::APPLY, u32::MAX);
            let mut kit = Kit::over(h);
            kit.engine.closed(DRIVER);
            kit.ask(6, OPERATOR, "swarm.list", serde_json::json!({}));
            let mut answered = None;
            for turn in 1..=50_u64 {
                kit.turn();
                if let Some(code) = kit.answer(6) {
                    assert_eq!(code, "internal");
                    answered = Some(turn);
                    break;
                }
                clock.advance(500);
                for (n, id) in (0..3).zip(&ids) {
                    let conn = turn.saturating_mul(100).saturating_add(n);
                    let p = serde_json::json!({"swarm_id": id});
                    kit.ask(conn, OPERATOR, "swarm.status", p);
                }
            }
            assert!(answered.is_some_and(|t| t <= 4), "{answered:?}");
            // Nobody waits any more, so the next one tries again.
            while !kit.engine.parked.is_empty() {
                kit.turn();
            }
            faults.disarm(points::APPLY);
            clock.advance(1_000);
            kit.ask(7, OPERATOR, "swarm.list", serde_json::json!({}));
            for _ in 0..4 {
                kit.turn();
            }
            assert_eq!(kit.answer(7).as_deref(), Some("ok"));
        }

        /// By the verifier: a request has to wait again, because a second Swarm opens while the
        /// first one is settled. It keeps its place, on its connection and before others.
        #[test]
        fn a_request_that_waits_again_keeps_its_place() {
            let mut kit = three_swarms();
            for (conn, swarm) in [(100, THREE[0]), (101, THREE[1])] {
                kit.attach(conn, DRIVER, swarm);
            }
            kit.engine.closed(100);
            let all = [(6, 1), (6, 2), (7, 3)];
            for (conn, id) in all {
                if !kit.engine.conns.contains_key(&conn) {
                    kit.connect(conn, OPERATOR, 1);
                }
                let list = serde_json::json!({"id": id, "method": "swarm.list", "params": {}});
                let list = serde_json::to_vec(&list).unwrap();
                kit.engine.frame(conn, list, Some(id));
            }
            let parked = |kit: &Kit| {
                let id = |p: &Parked| match p {
                    Parked::Request { id, .. } => *id,
                    Parked::Frame { id, .. } => id.unwrap(),
                };
                let ids: Vec<_> = (kit.engine.parked.iter().map(|(c, p)| (*c, id(p)))).collect();
                ids
            };
            assert_eq!(parked(&kit), all);
            kit.engine.settle();
            assert!(!kit.engine.service.is_settling());
            kit.engine.closed(101);
            for _ in 0..4 {
                kit.engine.unpark();
                assert_eq!(parked(&kit), all);
            }
            assert_eq!(kit.engine.global.queued.load(Ordering::Acquire), 3);
            kit.engine.settle();
            for left in 1..=3 {
                kit.engine.unpark();
                assert_eq!(parked(&kit), all[left..]);
            }
            assert_eq!(kit.engine.global.queued.load(Ordering::Acquire), 0);
        }

        /// By the verifier: how many turns a request waits at most beside a driver that does its
        /// best to hold it up, in random histories.
        ///
        /// The driver keeps two of four Swarms open whenever it can: it closes the connection
        /// that serves one and attaches to one that is settled now. Others ask all the time, some
        /// writes fail, and in every third history no write for the leases succeeds. Whoever
        /// asks on a connection that stays is answered within `LIMIT` turns, the driver too.
        fn churn(seed: u64) -> (u64, usize) {
            use swarm_kernel_testkit::store::points;
            const LIMIT: u64 = 40;
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut r = |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                usize::try_from(x >> 11).unwrap().checked_rem(n).unwrap()
            };
            let (h, ids, _) = four_swarms();
            let (faults, clock) = (h.faults.clone(), h.clock.clone());
            let mut kit = Kit::over(h);
            // Which connection serves a Swarm, which one asked to, and since when others wait.
            let mut serves: BTreeMap<usize, u64> = [(3, STAYS)].into();
            let mut attaching: BTreeMap<u64, usize> = BTreeMap::new();
            let mut waits: BTreeMap<u64, u64> = BTreeMap::new();
            let (mut next, mut worst, mut parked) = (100_u64, 0, 0);
            kit.engine.closed(DRIVER);
            let broken = seed.is_multiple_of(3);
            // Every second one of these drivers makes no mistake.
            let slips = seed.is_multiple_of(4) || seed % 4 == 3;
            for turn in 0..150_u64 {
                if broken {
                    faults.arm(points::APPLY, u32::MAX);
                } else if r(12) == 0 {
                    faults.arm(points::APPLY, u32::try_from(r(3)).unwrap());
                }
                for (n, id) in ids.iter().enumerate() {
                    // An attach to a Swarm that is open would only wait behind the others.
                    let now = !kit.engine.service.is_unsettled(&id.parse().unwrap());
                    let asked = attaching.values().any(|s| *s == n);
                    let tries = if slips { r(8) != 0 } else { now };
                    if !serves.contains_key(&n) && !asked && tries {
                        next = next.saturating_add(1);
                        kit.attach(next, DRIVER, id);
                        attaching.insert(next, n);
                        waits.insert(next, turn);
                    }
                }
                let open = |kit: &Kit<_>| {
                    let service: &Service<_> = &kit.engine.service;
                    let ids = ids.iter().map(|id| id.parse().unwrap());
                    ids.filter(|id| service.is_unsettled(id)).count()
                };
                while open(&kit) < 2 && !serves.is_empty() && (!slips || r(16) != 0) {
                    let n = *serves.keys().nth(r(serves.len())).unwrap();
                    kit.engine.closed(serves.remove(&n).unwrap());
                }
                for _ in 0..r(3) {
                    next = next.saturating_add(1);
                    let who = [OPERATOR, OBSERVER][r(2)];
                    if r(3) == 0 {
                        kit.ask(next, who, "swarm.list", serde_json::json!({}));
                    } else {
                        let p = serde_json::json!({"swarm_id": ids[r(4)]});
                        kit.ask(next, OPERATOR, "swarm.status", p);
                    }
                    waits.insert(next, turn);
                }
                clock.advance([0, 1, 300, 1_000][r(4)]);
                if kit.engine.service.is_settling() && (!slips || r(8) != 0) {
                    kit.engine.settle();
                } else {
                    let _ = kit.engine.tick();
                }
                kit.engine.unpark();
                parked = parked.max(kit.engine.parked.len());
                for conn in waits.keys().copied().collect::<Vec<_>>() {
                    let since = turn.saturating_sub(waits[&conn]);
                    if let Some(code) = kit.answer(conn) {
                        worst = worst.max(since);
                        waits.remove(&conn);
                        let n = attaching.remove(&conn);
                        if let Some(n) = n.filter(|_| code == "ok") {
                            serves.insert(n, conn);
                        }
                    } else {
                        assert!(since < LIMIT, "seed {seed}: {conn} waits for {since} turns");
                    }
                }
            }
            (worst, parked)
        }

        fn churns(seeds: std::ops::Range<u64>) {
            let env = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
            let first = env("SEED").unwrap_or(0);
            let all: Vec<_> = seeds
                .map(|seed| churn(first.saturating_add(seed)))
                .collect();
            let most = all.iter().map(|(_, parked)| parked).max();
            println!("MEASURED turns {:?}, parked {most:?}", all.iter().max());
            assert!(most > Some(&4), "nobody waited: {all:?}");
        }

        #[test]
        fn whoever_comes_and_goes_holds_up_nobody_for_long_1() {
            churns(0..6);
        }

        #[test]
        fn whoever_comes_and_goes_holds_up_nobody_for_long_2() {
            churns(6..12);
        }

        /// What the order of the requests costs: the time of each one, without the socket.
        #[test]
        #[ignore = "a measurement"]
        fn the_time_of_an_ordinary_call() {
            const CALLS: u64 = 20_000;
            for (method, params) in [
                ("swarm.status", serde_json::json!({"swarm_id": SWARM})),
                ("swarm.list", serde_json::json!({})),
            ] {
                let mut times = Vec::new();
                for _ in 0..7 {
                    let mut kit = Kit::over(one_swarm());
                    kit.engine.limits.tick_interval = std::time::Duration::from_secs(3_600);
                    for conn in 10..40 {
                        kit.connect(conn, if conn % 2 == 0 { OPERATOR } else { DRIVER }, 1);
                    }
                    let (tx, rx) = mpsc::channel();
                    for n in 0..CALLS {
                        let frame = serde_json::json!({"id": n + 1, "method": method,
                            "params": params});
                        kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                        tx.send(ToService::Frame {
                            conn: 10 + n % 30,
                            payload: serde_json::to_vec(&frame).unwrap(),
                            id: Some(n + 1),
                        })
                        .unwrap();
                    }
                    drop(tx);
                    let began = Instant::now();
                    run_engine(kit.engine, rx);
                    times.push(began.elapsed().as_micros() * 1_000 / u128::from(CALLS));
                }
                times.sort_unstable();
                println!("MEASURED {method}: {times:?} ns for each call");
            }
        }

        #[test]
        fn only_a_well_formed_operator_stop_uses_a_stop_turn() {
            let mut kit = Kit::over(one_swarm());
            let stop = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                "operation_id": "stop"});
            kit.waits(DRIVER, 1, "member.terminate", &stop);
            // An agent is a Swarm payer, even when it sends the same frame as an operator.
            kit.connect(19, DRIVER, 1);
            kit.engine.conns.get_mut(&19).unwrap().pays =
                (Payer::Swarm(SWARM.parse().unwrap()), None);
            kit.waits(19, 2, "member.terminate", &stop);
            let mut malformed = stop.clone();
            malformed["target_member_id"] = serde_json::json!("bob");
            kit.waits(OPERATOR, 3, "member.terminate", &malformed);
            assert_eq!(kit.engine.stops_waiting, 0);
            kit.waits(OPERATOR, 4, "member.terminate", &stop);
            assert_eq!(kit.engine.stops_waiting, 1);
            for _ in 0..4 {
                assert!(kit.engine.turn());
            }
            assert_eq!(kit.engine.stops_waiting, 0);
        }

        #[test]
        fn a_stop_that_parks_still_owes_ordinary_time_and_spends_its_payers_turn() {
            let h = one_swarm();
            let other = h.caller("other").unwrap();
            let mut kit = Kit::over(h);
            kit.principals.insert(20, other);
            kit.connect(20, 20, 1);
            kit.connect(21, 20, 1);
            kit.connect(22, OPERATOR, 1);
            kit.engine.closed(DRIVER);
            assert!(kit.engine.service.is_unsettled(&SWARM.parse().unwrap()));
            let mut time: u64 = 0;
            kit.engine.clock = Box::new(move || {
                time = time.saturating_add(600_000);
                time
            });
            let stop = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                "operation_id": "stop"});
            kit.waits(OPERATOR, 1, "member.terminate", &stop);
            for id in 1..=8 {
                kit.waits(22, id, "member.terminate", &stop);
            }
            kit.waits(20, 1, "member.terminate", &stop);
            kit.waits(21, 1, "swarm.list", &serde_json::json!({}));
            assert!(kit.engine.turn());
            assert!(matches!(
                kit.engine.parked.front(),
                Some((
                    OPERATOR,
                    Parked::Request {
                        stop_arrival: Some(_),
                        ..
                    }
                ))
            ));
            assert!(kit.engine.turn());
            assert!(
                kit.answer(21).is_some(),
                "the parked stop owes ordinary time"
            );
            assert!(kit.answer(20).is_none());
            assert!(kit.engine.turn());
            assert!(kit.answer(20).is_some(), "the other payer gets its stop");
        }

        #[test]
        fn waking_a_parked_stop_does_not_run_it_outside_the_scheduler() {
            let mut kit = Kit::over(one_swarm());
            let params = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                "operation_id": "stop"});
            let payload = request(1, "member.terminate", &params);
            let Ok(Envelope::Request { params, .. }) = envelope::decode(&payload) else {
                panic!("request");
            };
            let params = envelope::parse_params(Method::MemberTerminate, params).unwrap();
            let place = kit.engine.conns[&OPERATOR].place(OPERATOR);
            kit.engine.park(
                0,
                OPERATOR,
                Parked::Request {
                    id: 1,
                    method: Method::MemberTerminate,
                    params: Box::new(params),
                    stop_arrival: Some(1),
                    ready_stop: false,
                    waits_for: Vec::new(),
                    waited: BTreeSet::new(),
                },
            );
            kit.engine.stops_waiting = 1;
            kit.engine.turns.worked(&place.payer, Order::Stop, 600_000);
            kit.engine.unpark();
            assert!(kit.answer(OPERATOR).is_none());
            kit.ask(
                23,
                OPERATOR,
                "operation.lookup",
                serde_json::json!({
                    "method": "member.terminate", "operation_id": "stop"
                }),
            );
            kit.engine.unpark();
            assert!(
                kit.answer(23).is_none(),
                "the lookup still sees the older parked stop"
            );
            kit.waits(DRIVER, 1, "swarm.list", &serde_json::json!({}));
            assert!(kit.engine.turn());
            assert!(kit.answer(DRIVER).is_some());
            assert!(kit.answer(OPERATOR).is_none());
            assert!(kit.engine.turn());
            assert!(kit.answer(OPERATOR).is_some());
            kit.engine.unpark();
            assert!(kit.answer(23).is_some());
            assert_eq!(kit.engine.stops_waiting, 0);
        }

        #[test]
        fn ready_parked_ordinary_work_can_pay_debt_but_observers_do_not_delay_a_stop() {
            for (other, expect_stop) in [(DRIVER, false), (OBSERVER, true)] {
                let mut kit = Kit::over(one_swarm());
                kit.engine.clock = Box::new(|| 0);
                let place = kit.engine.conns[&OPERATOR].place(OPERATOR);
                kit.engine.turns.worked(&place.payer, Order::Stop, 600_000);
                let list = request(1, "swarm.list", &serde_json::json!({}));
                kit.engine.park(
                    0,
                    other,
                    Parked::Frame {
                        payload: list,
                        id: Some(1),
                    },
                );
                let stop = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                    "operation_id": "stop"});
                kit.waits(OPERATOR, 1, "member.terminate", &stop);
                let mut beat = Beat::new();
                kit.engine.round(&mut beat);
                assert_eq!(kit.answer(OPERATOR).is_some(), expect_stop);
                assert!(kit.answer(other).is_some());
                if !expect_stop {
                    kit.engine.round(&mut beat);
                    assert!(kit.answer(OPERATOR).is_some());
                }
            }
        }

        /// #3016: an operator has just had a request of 600 ms, as a `stop_all` of a full Swarm is,
        /// and stops something else beside others who never pause.
        #[test]
        #[ignore = "a measurement"]
        fn how_long_the_next_stop_waits() {
            for others in [0_u64, 8, 60] {
                let mut kit = Kit::over(one_swarm());
                let began = Instant::now();
                kit.engine.clock =
                    Box::new(move || u64::try_from(began.elapsed().as_micros()).unwrap());
                kit.engine.limits.tick_interval = Duration::from_secs(3_600);
                let list = serde_json::json!({});
                for n in 0..others {
                    let conn = 100 + n;
                    kit.connect(conn, DRIVER, 1);
                    let who = Payer::Driver(swarm_kernel_core::ids::DriverId::from_u128(n.into()));
                    kit.engine.conns.get_mut(&conn).unwrap().pays = (who, None);
                    for id in 1..=2 {
                        kit.waits(conn, id, "swarm.list", &list);
                    }
                }
                let me = kit.engine.conns[&OPERATOR].place(OPERATOR);
                let charged = kit
                    .engine
                    .charge(&me, |_| std::thread::sleep(Duration::from_millis(600)));
                kit.engine.turns.worked(&me.payer, Order::Stop, charged);
                let stop = serde_json::json!({"swarm_id": SWARM, "scope": "stop_all",
                    "operation_id": "stop"});
                kit.waits(OPERATOR, 1, "member.terminate", &stop);
                let (mut beat, sent, mut runs) = (Beat::new(), Instant::now(), 2);
                loop {
                    if let Some(answer) = kit.answer(OPERATOR) {
                        assert_eq!(answer, "ok", "{others} other payers");
                        break;
                    }
                    assert!(sent.elapsed() < Duration::from_secs(120), "no stop answer");
                    kit.engine.round(&mut beat);
                    runs += 1;
                    // Whoever has been answered asks again.
                    for conn in (0..others).map(|n| 100 + n) {
                        if kit.answer(conn).is_some() {
                            kit.waits(conn, runs, "swarm.list", &list);
                        }
                    }
                }
                println!(
                    "MEASURED {others} others: {} ms",
                    sent.elapsed().as_millis()
                );
            }
        }

        /// The stop and the end of everybody who could send arrive together: that is an orderly
        /// stop, also with a request that still waits.
        #[test]
        fn a_stop_that_comes_with_the_end_of_the_channel_is_in_order() {
            for waits in [false, true] {
                let mut kit = Kit::over(one_swarm());
                let mut received = kit.received.remove(&OPERATOR).unwrap();
                let (tx, rx) = mpsc::channel();
                if waits {
                    let request =
                        serde_json::json!({"id": 1, "method": "swarm.list", "params": {}});
                    kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                    let sent = tx.send(ToService::Frame {
                        conn: OPERATOR,
                        payload: serde_json::to_vec(&request).unwrap(),
                        id: Some(1),
                    });
                    assert!(sent.is_ok());
                }
                let deadline = Instant::now() + std::time::Duration::from_secs(20);
                assert!(tx.send(ToService::Shutdown { deadline }).is_ok());
                drop(tx);
                let report = run_engine(kit.engine, rx);
                assert!(report.drained, "{waits}");
                assert_eq!(matches!(received.try_recv(), Ok(Out::Frame(_))), waits);
            }
        }

        /// More arrives than the loop takes at once. Wherever a request, the end of a connection
        /// and the stop stand then, none of them is lost.
        #[test]
        fn no_message_is_lost_when_many_arrive_together() {
            let first = MESSAGES_AT_ONCE - 1;
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                for before in [first - 2, first - 1, first, first + 1, 2 * first + 1] {
                    let mut kit = Kit::over(one_swarm());
                    let mut received = kit.received.remove(&OPERATOR).unwrap();
                    let global = kit.engine.global.clone();
                    let (tx, rx) = mpsc::channel();
                    let deadline = Instant::now() + std::time::Duration::from_secs(5);
                    for _ in 0..before {
                        assert!(tx.send(ToService::Wake).is_ok());
                    }
                    for what in order {
                        let request =
                            serde_json::json!({"id": 1, "method": "swarm.list", "params": {}});
                        let message = match what {
                            0 => {
                                global.queued.fetch_add(1, Ordering::AcqRel);
                                ToService::Frame {
                                    conn: OPERATOR,
                                    payload: serde_json::to_vec(&request).unwrap(),
                                    id: Some(1),
                                }
                            }
                            1 => ToService::Closed { conn: DRIVER },
                            _ => ToService::Shutdown { deadline },
                        };
                        assert!(tx.send(message).is_ok());
                    }
                    drop(tx);
                    let at = format!("{order:?} after {before}");
                    let mut report = run_engine(kit.engine, rx);
                    assert!(report.drained, "{at}");
                    // What closed before the stop has ended: nothing is left to end.
                    let place = |what| order.iter().position(|w| *w == what);
                    if place(1) < place(2) {
                        let left = report.service.end_connection(ConnectionId(DRIVER));
                        assert!(left.is_empty(), "{at}");
                    }
                    assert!(matches!(received.try_recv(), Ok(Out::Frame(_))), "{at}");
                    assert_eq!(global.queued.load(Ordering::Acquire), 0, "{at}");
                }
            }
        }

        /// The service thread settles by itself, and a kernel that is told to stop answers what
        /// waits for that.
        #[test]
        fn the_service_thread_settles_a_closed_connection() {
            let mut kit = Kit::over(one_swarm());
            let mut received = kit.received.remove(&OPERATOR).unwrap();
            kit.engine.limits.tick_interval = std::time::Duration::from_secs(3_600);
            let (tx, rx) = mpsc::channel();
            let request = serde_json::json!({"id": 1, "method": "swarm.list", "params": {}});
            kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
            for m in [
                ToService::Closed { conn: DRIVER },
                ToService::Frame {
                    conn: OPERATOR,
                    payload: serde_json::to_vec(&request).unwrap(),
                    id: Some(1),
                },
                ToService::Shutdown {
                    deadline: Instant::now() + std::time::Duration::from_secs(20),
                },
            ] {
                assert!(tx.send(m).is_ok());
            }
            let report = run_engine(kit.engine, rx);
            assert!(report.drained);
            let Ok(Out::Frame(bytes)) = received.try_recv() else {
                panic!("no answer");
            };
            let v: serde_json::Value = serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
            assert!(v["result"]["swarms"].is_array(), "{v}");
        }

        /// SPEC §13.7: what an observer asks is served only when nobody else waits, however early
        /// it came.
        #[test]
        fn an_observer_waits_until_nobody_else_does() {
            let mut kit = Kit::over(one_swarm());
            let ask = |id: u64| {
                serde_json::to_vec(
                    &serde_json::json!({"id": id, "method": "swarm.list", "params": {}}),
                )
                .unwrap()
            };
            let shadow = |kit: &mut Kit, id: u64| {
                let global = &kit.engine.global;
                global.queued.fetch_add(1, Ordering::AcqRel);
                lock(&global.shadow_frames).push_back(ShadowFrame {
                    conn: OBSERVER,
                    payload: ask(id),
                    id: Some(id),
                });
            };
            shadow(&mut kit, 1);
            shadow(&mut kit, 2);
            let main = |kit: &mut Kit, conn: u64, id: u64| {
                kit.engine.global.queued.fetch_add(1, Ordering::AcqRel);
                kit.engine.arrives(conn, ask(id), Some(id));
            };
            main(&mut kit, OPERATOR, 3);
            main(&mut kit, DRIVER, 4);
            kit.engine.limits.tick_interval = Duration::from_secs(3_600);
            let mut beat = Beat::new();
            let mut order = Vec::new();
            let mut step = |kit: &mut Kit| {
                kit.engine.round(&mut beat);
                for conn in [OPERATOR, DRIVER, OBSERVER] {
                    if kit.answer(conn).is_some() {
                        order.push(conn);
                    }
                }
            };
            for _ in 0..3 {
                step(&mut kit);
            }
            // One that comes later still goes first.
            main(&mut kit, OPERATOR, 5);
            for _ in 0..3 {
                step(&mut kit);
            }
            assert_eq!(order[2..], [OBSERVER, OPERATOR, OBSERVER]);
            assert!(!order[..2].contains(&OBSERVER), "{order:?}");
            assert!(lock(&kit.engine.global.shadow_frames).is_empty());
            assert_eq!(kit.engine.global.queued.load(Ordering::Acquire), 0);
        }

        /// Whoever ends a connection, and wherever its requests are then, nothing of it stays: not
        /// in the order, not among those that wait, and not among the connections.
        #[test]
        fn nothing_of_a_connection_stays() {
            use swarm_kernel_proto::b64;
            const CONN: u64 = 7_654_321;
            let logged_in = ["client", "protocol", "token", "revoked", "idle"];
            let logins = [
                "says nothing",
                "says hello",
                "nobody",
                "wrong token",
                "full",
                "logs in",
            ];
            // Where its last requests are when the end comes.
            for stage in ["over", "waiting", "parked"] {
                for how in logged_in.into_iter().chain(logins) {
                    let name = format!("{how}, {stage}");
                    let mut kit = Kit::over(one_swarm());
                    let random = SeededRandom::new(11);
                    let who = kit.principals[&OPERATOR].principal;
                    let store = kit.engine.service.store_mut();
                    let token = rotate_principal(store, &random, &who, AT).unwrap().token;
                    if stage == "parked" {
                        // A Swarm that has to be settled first.
                        kit.engine.closed(DRIVER);
                    }
                    kit.connect(CONN, OPERATOR, 2);
                    let list = |kit: &mut Kit, id: u64| {
                        kit.waits(CONN, id, "swarm.list", &serde_json::json!({}));
                    };
                    if logged_in.contains(&how) {
                        for id in 1..=2 {
                            list(&mut kit, id);
                        }
                        match how {
                            "protocol" => kit.waits(CONN, 3, "hello", &serde_json::json!({})),
                            "token" | "idle" => {
                                let store = kit.engine.service.store_mut();
                                rotate_principal(store, &random, &who, AT).unwrap();
                            }
                            "revoked" => {
                                assert!(kit.engine.service.revoke_principal(&who).is_ok());
                            }
                            _ => {}
                        }
                        list(&mut kit, 4);
                    } else {
                        let shared = kit.engine.conns.remove(&CONN).unwrap().shared;
                        shared.authenticated.store(false, Ordering::Release);
                        kit.engine.authenticated = kit.engine.conns.len();
                        kit.engine.open(CONN, shared);
                        let role = if how == "nobody" { how } else { "operator" };
                        let hello = serde_json::json!({"versions": ["0.4"], "role": role,
                            "capabilities": [], "client_nonce": b64::encode(&[1; 32])});
                        if how != "says nothing" {
                            kit.waits(CONN, 1, "hello", &hello);
                        }
                        let token = match how {
                            "wrong token" => b64::encode(&[7; 32]),
                            _ => token,
                        };
                        if how == "full" {
                            kit.engine.limits.authenticated = 0;
                        }
                        if ["wrong token", "full", "logs in"].contains(&how) {
                            kit.waits(CONN, 2, "auth", &serde_json::json!({"token": token}));
                        }
                        if how == "logs in" && stage != "waiting" {
                            while kit.engine.turn() {}
                            let open = kit.engine.conns.len();
                            assert_eq!(kit.engine.authenticated, open, "{name}");
                            list(&mut kit, 3);
                        }
                    }
                    match stage {
                        "over" => kit.rounds(),
                        "parked" => while kit.engine.turn() {},
                        _ => {}
                    }
                    if how == "idle" {
                        kit.engine.close_stale(false);
                    }
                    kit.engine.closed(CONN);
                    // The end can be reported only once, but a second one does no harm.
                    kit.engine.closed(CONN);
                    kit.rounds();
                    kit.rounds();
                    assert!(!kit.engine.conns.contains_key(&CONN), "{name}");
                    let left = format!("{:?}", kit.engine.turns);
                    assert!(!left.contains(&CONN.to_string()), "{name}: {left}");
                    let left = format!("{:?}", lock(&kit.engine.global.places));
                    assert!(!left.contains(&CONN.to_string()), "{name}: {left}");
                    assert!(kit.engine.parked.is_empty(), "{name}");
                    assert_eq!(
                        kit.engine.global.queued.load(Ordering::Acquire),
                        0,
                        "{name}"
                    );
                    let open = kit.engine.conns.len();
                    assert_eq!(kit.engine.authenticated, open, "{name}");
                }
            }
        }

        impl std::fmt::Debug for Waiting {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{:?}", self.id)
            }
        }

        /// By the verifier: the agents of a Swarm pay as this Swarm, not together with those of
        /// others or with logins. One that sends a message and closes at once has sent it.
        #[test]
        fn agents_pay_as_their_swarm_and_send_what_they_sent() {
            let (mut h, ids, _) = four_swarms();
            let mut driver = h.caller("drv").unwrap();
            let agents = [(0, DRIVER), (3, STAYS)].map(|(n, conn)| {
                driver.connection = Some(ConnectionId(conn));
                let session = format!("sess_00{n:023}0");
                let p = serde_json::json!({"swarm_id": ids[n], "ttl_ms": 3_600_000,
                    "session": {"session_id": session, "epoch": 1}});
                let r = h.call(&driver, "session.credential.issue", &p);
                let id = r.ok().unwrap()["credential_id"].clone();
                let id = id.as_str().unwrap().parse().unwrap();
                let mut agent = Caller::session(id, ids[n].parse().unwrap());
                agent.member = Some("lead".parse().unwrap());
                agent
            });
            let mut kit = Kit::over(h);
            for (who, agent) in (20..).zip(agents) {
                kit.principals.insert(who, agent);
            }
            for conn in 100..104 {
                kit.connect(conn, 20, 1);
                for id in 1..=30 {
                    kit.waits(conn, id, "session.info", &serde_json::json!({}));
                }
            }
            kit.connect(200, 21, 1);
            kit.engine.limits.tick_interval = Duration::from_secs(3_600);
            let mut beat = Beat::new();
            for id in 1..=6 {
                kit.waits(200, id, "session.info", &serde_json::json!({}));
            }
            for _ in 0..13 {
                kit.engine.round(&mut beat);
            }
            for _ in 1..=6 {
                assert_eq!(kit.answer(200).as_deref(), Some("ok"));
            }
            let send = serde_json::json!({"to": "bob", "thread_id": "t", "summary": "s",
                "body": "b", "idempotency_key": "last"});
            kit.waits(200, 7, "message.send", &send);
            kit.engine.closed(200);
            kit.rounds();
            assert!(!kit.engine.conns.contains_key(&200));
            assert_eq!(kit.answer(200).as_deref(), Some("ok"));
        }

        /// By the verifier. Whatever the kernel does for a request is time of whoever sent it (SPEC §8
        /// "Everybody who waits gets the same time"), also when that request has to wait and an
        /// older one of the same principal runs in its place.
        #[test]
        #[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
        fn a_request_that_waits_costs_the_time_of_its_sender() {
            // Nanoseconds that 63 turns took and that nobody was charged for. An agent may not even
            // ask for a look-up.
            let run = |agent: bool, bytes: usize| {
                let (mut h, ids, _) = four_swarms();
                let mut driver = h.caller("drv").unwrap();
                driver.connection = Some(ConnectionId(DRIVER));
                let p = serde_json::json!({"swarm_id": ids[0], "ttl_ms": 3_600_000,
                    "session": {"session_id": format!("sess_{}", "0".repeat(26)), "epoch": 1}});
                let r = h.call(&driver, "session.credential.issue", &p);
                let id = r.ok().unwrap()["credential_id"].clone();
                let id = id.as_str().unwrap().parse().unwrap();
                let mut session = Caller::session(id, ids[0].parse().unwrap());
                session.member = Some("lead".parse().unwrap());
                let mut kit = Kit::over(h);
                kit.principals.insert(20, session);
                let (who, cheap) = if agent {
                    (20, "session.info")
                } else {
                    (DRIVER, "swarm.list")
                };
                kit.connect(6, who, 1);
                kit.connect(7, who, 1);
                let start = Instant::now();
                let nanos = move || u64::try_from(start.elapsed().as_nanos()).unwrap();
                let charged = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let (note, mut began) = (charged.clone(), None);
                kit.engine.clock = Box::new(move || {
                    let now = nanos();
                    match began.take() {
                        None => began = Some(now),
                        Some(b) => {
                            note.fetch_add(now - b, Ordering::Relaxed);
                        }
                    }
                    now
                });
                for id in 1..=63 {
                    kit.waits(6, id, cheap, &serde_json::json!({}));
                }
                let ask = serde_json::json!({"method": "driver.attach",
                    "operation_id": "x".repeat(bytes)});
                kit.waits(7, 1, "operation.lookup", &ask);
                let before = nanos();
                for _ in 0..63 {
                    assert!(kit.engine.turn());
                }
                let took = nanos() - before;
                assert!(kit.engine.turns.holds(&kit.engine.conns[&7].place(7)));
                took - charged.load(Ordering::Relaxed)
            };
            // The best of three, because the host has other work too.
            let best = |agent, bytes| (0..3).map(|_| run(agent, bytes)).min().unwrap();
            let unpaid = [false, true].map(|agent| (best(agent, 10), best(agent, 1_000_000)));
            assert!(
                unpaid.iter().all(|(small, large)| *large < small * 20),
                "nanoseconds that nobody pays for, for a small and a large request of a driver and \
                 of an agent: {unpaid:?}"
            );
        }

        /// By the verifier: the time for the end is over. Whatever still waits gets `internal`, also
        /// what comes behind the stop, and is counted out (SPEC §12.1).
        #[test]
        fn what_waits_when_the_time_is_over_is_refused() {
            let mut kit = Kit::over(one_swarm());
            let mut received = kit.received.remove(&OPERATOR).unwrap();
            let global = kit.engine.global.clone();
            let (tx, rx) = mpsc::channel();
            for id in 1..=6 {
                if id == 5 {
                    let deadline = Instant::now();
                    assert!(tx.send(ToService::Shutdown { deadline }).is_ok());
                }
                global.queued.fetch_add(1, Ordering::AcqRel);
                let frame = ToService::Frame {
                    conn: OPERATOR,
                    payload: request(id, "swarm.list", &serde_json::json!({})),
                    id: Some(id),
                };
                assert!(tx.send(frame).is_ok());
            }
            assert!(!run_engine(kit.engine, rx).drained);
            let mut got = BTreeMap::new();
            while let Ok(Out::Frame(bytes)) = received.try_recv() {
                let v: serde_json::Value = serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                let code = v["error"]["code"].as_str().unwrap_or("ok").to_owned();
                got.insert(v["id"].as_u64().unwrap(), code);
            }
            let codes: Vec<_> = got.values().map(String::as_str).collect();
            // One request runs in each loop.
            assert_eq!(
                codes,
                [
                    "ok", "internal", "internal", "internal", "internal", "internal"
                ]
            );
            assert_eq!(global.queued.load(Ordering::Acquire), 0);
        }

        /// By the verifier: a driver that comes back many times before the timer looks waits for no
        /// pass (#2958).
        #[test]
        fn a_driver_that_comes_back_between_two_passes_waits_for_nothing() {
            let (h, ids, _) = four_swarms();
            let mut kit = Kit::over(h);
            kit.engine.closed(DRIVER);
            kit.turn();
            for conn in 100..110 {
                kit.attach(conn, DRIVER, &ids[0]);
                kit.turn();
                assert_eq!(kit.answer(conn).as_deref(), Some("ok"), "{conn}");
                kit.engine.closed(conn);
                kit.turn();
            }
        }

        /// By the verifier: the report is not the first thing that waits when the connection closes.
        /// All of that still comes before what the driver asks on its next one (SPEC §8).
        #[test]
        fn a_report_behind_other_requests_finds_its_lease() {
            use swarm_kernel_core::delivery::DeliveryState as State;
            use swarm_kernel_core::traits::OutboxStore as _;
            let (h, ids, leases) = four_swarms();
            let mut kit = Kit::over(h);
            for id in 1..=5 {
                kit.waits(DRIVER, id, "swarm.list", &serde_json::json!({}));
            }
            let report = serde_json::json!({"delivery_id": leases[0].to_string(),
                "lease_epoch": 1, "outcome": {"kind": "handed_off"}});
            kit.waits(DRIVER, 6, "driver.report", &report);
            kit.engine.closed(DRIVER);
            kit.connect(7, DRIVER, 1);
            let attach = serde_json::json!({"swarm_id": ids[0], "worker_generation": 2,
                "binding_kinds": ["paseo"], "operation_id": "again"});
            kit.waits(7, 1, "driver.attach", &attach);
            kit.rounds();
            assert_eq!(kit.answer(7).as_deref(), Some("ok"));
            let store = kit.engine.service.store();
            let state = store.delivery(&leases[0]).unwrap().unwrap().status.state;
            assert_eq!(state, State::HandedOff);
        }

        /// By the verifier: a connection that the kernel itself ended, after an error of the
        /// protocol, a rotated token or while it was idle, leaves nothing in the order of the
        /// requests. Otherwise an agent that does this again and again fills the memory.
        #[test]
        fn a_connection_that_the_kernel_ended_leaves_nothing_behind() {
            const CONN: u64 = 7_654_321;
            for how in ["client", "protocol", "token", "idle"] {
                let mut kit = Kit::over(one_swarm());
                kit.connect(CONN, DRIVER, 1);
                kit.waits(CONN, 1, "swarm.list", &serde_json::json!({}));
                kit.rounds();
                assert_eq!(kit.answer(CONN).as_deref(), Some("ok"), "{how}");
                match how {
                    "protocol" => kit.waits(CONN, 2, "hello", &serde_json::json!({})),
                    "token" | "idle" => kit.rotate(DRIVER),
                    _ => {}
                }
                if how == "token" {
                    kit.waits(CONN, 2, "swarm.list", &serde_json::json!({}));
                }
                kit.rounds();
                if how == "idle" {
                    kit.engine.close_stale(false);
                }
                kit.engine.closed(CONN);
                kit.rounds();
                assert!(!kit.engine.conns.contains_key(&CONN), "{how}");
                let left = format!("{:?}", kit.engine.turns);
                assert!(!left.contains(&CONN.to_string()), "{how}: {left}");
            }
        }

        /// By the verifier: whatever ends a connection, and wherever its requests wait then, each
        /// one is counted out once. Random histories: logins that are good, wrong or cut off,
        /// requests, errors of the protocol, attaches and closes, with Swarms that wait to be
        /// settled. What a connection asked before the end comes in its order, and everything
        /// is answered on a connection that made no mistake, also when its client is gone.
        #[test]
        fn whatever_ends_a_connection_the_count_is_right() {
            let first = std::env::var("SEED").ok().and_then(|s| s.parse().ok());
            let first = first.unwrap_or(0_u64);
            let most = (first..first + 8).map(whatever_ends).max();
            assert!(most > Some(4), "{most:?}");
        }

        #[derive(Default)]
        struct Asked {
            next: u64,
            /// What has to be answered, in this order.
            open: VecDeque<u64>,
            /// It made a mistake: what comes behind that is not carried out.
            wrong: bool,
        }

        #[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
        fn whatever_ends(seed: u64) -> usize {
            use swarm_kernel_proto::b64;
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut r = |n: usize| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                usize::try_from(x >> 11).unwrap().checked_rem(n).unwrap()
            };
            let (h, ids, _) = four_swarms();
            let mut kit = Kit::over(h);
            kit.connect(STAYS, DRIVER, 1);
            let mut asked: BTreeMap<u64, Asked> = [OPERATOR, DRIVER, OBSERVER, STAYS]
                .map(|c| (c, Asked::default()))
                .into();
            let mut logins: BTreeMap<u64, bool> = BTreeMap::new();
            let mut gone: BTreeSet<u64> = BTreeSet::new();
            let (mut next, mut parked) = (100_u64, 0);
            let mut beat = Beat::new();
            kit.engine.limits.tick_interval = Duration::ZERO;
            for _ in 0..250 {
                match r(10) {
                    0 => {
                        next += 1;
                        kit.connect(next, [OPERATOR, DRIVER][r(2)], 1);
                        asked.insert(next, Asked::default());
                    }
                    1 => {
                        // One that has not logged in, with one request at a time.
                        next += 1;
                        kit.connect(next, OPERATOR, 1);
                        let shared = kit.engine.conns.remove(&next).unwrap().shared;
                        kit.engine.authenticated -= 1;
                        shared.authenticated.store(false, Ordering::Release);
                        kit.engine.open(next, shared);
                        logins.insert(next, true);
                        let role = ["operator", "nobody"][r(2)];
                        let hello = serde_json::json!({"versions": ["0.4"],
                            "role": role, "capabilities": [],
                            "client_nonce": b64::encode(&[1; 32])});
                        kit.waits(next, 1, "hello", &hello);
                    }
                    2 => {
                        if let Some(conn) = logins.keys().nth(r(logins.len().max(1))).copied() {
                            kit.engine.closed(conn);
                            logins.remove(&conn);
                            gone.insert(conn);
                        }
                    }
                    3 | 4 if asked.len() > gone.len() => {
                        let open: Vec<u64> = asked
                            .keys()
                            .filter(|c| !gone.contains(c))
                            .copied()
                            .collect();
                        if let Some(conn) = open.get(r(open.len().max(1))) {
                            kit.engine.closed(*conn);
                            gone.insert(*conn);
                        }
                    }
                    _ => {
                        let open: Vec<u64> = asked
                            .keys()
                            .filter(|c| !gone.contains(c))
                            .copied()
                            .collect();
                        let Some(conn) = open.get(r(open.len().max(1))).copied() else {
                            continue;
                        };
                        let a = asked.get_mut(&conn).unwrap();
                        a.next += 1;
                        let id = a.next;
                        let swarm = &ids[r(4)];
                        if conn == OBSERVER {
                            let global = &kit.engine.global;
                            global.queued.fetch_add(1, Ordering::AcqRel);
                            assert!(lock(&global.places).take(conn, ONE));
                            lock(&global.shadow_frames).push_back(ShadowFrame {
                                conn,
                                payload: request(id, "swarm.list", &serde_json::json!({})),
                                id: Some(id),
                            });
                            a.open.push_back(id);
                            continue;
                        }
                        let (method, p) = match r(8) {
                            0 => ("hello", serde_json::json!({})),
                            1 | 2 => (
                                "driver.attach",
                                serde_json::json!({"swarm_id": swarm,
                                "worker_generation": next, "binding_kinds": ["paseo"],
                                "operation_id": format!("a{conn}-{id}")}),
                            ),
                            3 | 4 => ("swarm.status", serde_json::json!({"swarm_id": swarm})),
                            _ => ("swarm.list", serde_json::json!({})),
                        };
                        if !a.wrong {
                            a.open.push_back(id);
                        }
                        a.wrong |= method == "hello";
                        kit.waits(conn, id, method, &p);
                    }
                }
                // More requests get their turn than the settling has steps.
                match r(8) {
                    0 => kit.engine.round(&mut beat),
                    1..=3 => {
                        kit.engine.turn();
                    }
                    _ => {}
                }
                parked = parked.max(kit.engine.parked.len());
            }
            for _ in 0..1_500 {
                if kit.engine.global.queued.load(Ordering::Acquire) == 0 {
                    break;
                }
                kit.engine.round(&mut beat);
            }
            for (conn, a) in &mut asked {
                let received = kit.received.get_mut(conn).unwrap();
                while let Ok(out) = received.try_recv() {
                    let Out::Frame(bytes) = out else { continue };
                    let v: serde_json::Value =
                        serde_json::from_slice(bytes.get(4..).unwrap()).unwrap();
                    if let Some(id) = v.get("id") {
                        assert_eq!(id.as_u64(), a.open.pop_front(), "seed {seed}: {conn} {v}");
                    }
                }
                assert!(
                    a.open.is_empty(),
                    "seed {seed}: {conn} waits for {:?}",
                    a.open
                );
            }
            let global = &kit.engine.global;
            assert_eq!(global.queued.load(Ordering::Acquire), 0, "seed {seed}");
            assert_eq!(lock(&global.places).waiting(), 0, "seed {seed}");
            assert!(kit.engine.turns.is_empty() && kit.engine.parked.is_empty());
            for conn in &gone {
                assert!(!kit.engine.conns.contains_key(conn), "seed {seed}: {conn}");
            }
            assert_eq!(
                kit.engine.conns.len(),
                asked.len() + logins.len() - gone.iter().filter(|c| asked.contains_key(c)).count(),
                "seed {seed}"
            );
            parked
        }

        /// A request of an observer that waits for the settling keeps its place among those of
        /// observers (SPEC §13.7).
        #[test]
        fn a_parked_request_of_an_observer_keeps_its_place() {
            let mut kit = Kit::over(one_swarm());
            let ask = Ask {
                bytes: 1,
                acts: None,
            };
            let global = kit.engine.global.clone();
            let takes = || lock(&global.places).take(OBSERVER, ask);
            let payer = kit.engine.conns[&OBSERVER].place(OBSERVER).payer;
            lock(&global.places).open(Place {
                conn: OBSERVER,
                payer,
                member: None,
            });
            let all = kit.engine.limits.shadow_queue;
            assert_eq!((0..=all).filter(|_| takes()).count(), all);
            kit.engine.closed(DRIVER);
            global.queued.fetch_add(1, Ordering::AcqRel);
            lock(&global.shadow_frames).push_back(ShadowFrame {
                conn: OBSERVER,
                payload: request(1, "swarm.list", &serde_json::json!({})),
                id: Some(1),
            });
            kit.engine.shadow_turn();
            assert_eq!(kit.engine.parked.len(), 1);
            assert!(!takes(), "it has only begun to wait");
            for _ in 0..20 {
                kit.turn();
            }
            assert_eq!(kit.answer(OBSERVER).as_deref(), Some("ok"));
            assert_eq!((0..2).filter(|_| takes()).count(), 1);
        }

        /// What the rules for connections ask the service (SPEC §8).
        #[test]
        fn the_service_knows_who_is_attached_and_which_swarms_it_serves() {
            let mut kit = three_swarms();
            let [a, b, c] = THREE.map(|s| s.parse::<SwarmId>().unwrap());
            assert!(kit.engine.service.attached().is_empty());
            kit.attach(10, DRIVER, THREE[0]);
            assert_eq!(kit.answer(10).as_deref(), Some("ok"));
            let service = &kit.engine.service;
            assert_eq!(service.attached(), [ConnectionId(10)].into());
            assert!(service.has_authority(&a));
            let native = serde_json::json!({"authority": {THREE[0]: {"authority": "native",
                "native_mode": "off", "mode_revision": 1}}});
            let h = swarm_kernel_testkit::vectors::authority_harness::<MemoryStore>(&native);
            assert!(
                !h.unwrap().service.has_authority(&a),
                "it is not under the kernel"
            );
            let others =
                |but: &[SwarmId], most| service.others(&but.iter().copied().collect(), most);
            assert_eq!(others(&[], 8), 3);
            assert_eq!(others(&[a], 8), 2);
            assert_eq!(others(&[], 1), 1);
            assert_eq!(others(&[a, b, c], 8), 0);
            // Eight connections of the driver beside the attached one, and no more.
            let who = kit.principals[&DRIVER].principal;
            for conn in 11..18 {
                assert_eq!(kit.engine.seat(DRIVER, who), Ok(()), "{conn}");
                kit.connect(conn, DRIVER, 1);
            }
            assert_eq!(kit.engine.seat(DRIVER, who), Err("driver connection"));
            kit.engine.closed(11);
            assert_eq!(kit.engine.seat(DRIVER, who), Ok(()));
        }

        /// What the rules for connections know of the work of one: whether it has had an answer, and
        /// since when it rests.
        #[test]
        fn an_answer_is_work() {
            let mut kit = three_swarms();
            let of = |kit: &Kit<MemoryStore>| {
                let c = &kit.engine.conns[&10];
                (c.asked, c.since)
            };
            kit.connect(10, DRIVER, 1);
            kit.engine.clock = Box::new(|| 7_000);
            let before = of(&kit);
            assert!(!before.0);
            kit.waits(10, 1, "swarm.list", &serde_json::json!({}));
            assert_eq!(of(&kit), before, "it waits");
            assert!(kit.engine.turn());
            assert_eq!(of(&kit), (true, 7_000));
        }

        /// The kernel closes only a connection without work, and its place is free at once.
        #[test]
        fn only_a_connection_without_work_gives_way() {
            let mut kit = Kit::new();
            let shared = kit.engine.conns[&OPERATOR].shared.clone();
            lock(&shared.in_flight).insert(1);
            assert!(!kit.engine.gives_way(OPERATOR), "a request");
            lock(&shared.in_flight).clear();
            shared.partial.store(true, Ordering::Release);
            assert!(!kit.engine.gives_way(OPERATOR), "a part of a frame");
            shared.partial.store(false, Ordering::Release);
            shared.out_bytes.store(1, Ordering::Release);
            assert!(!kit.engine.gives_way(OPERATOR), "an answer on its way");
            shared.out_bytes.store(0, Ordering::Release);
            assert!(kit.take(OPERATOR).is_empty());
            assert_eq!(kit.engine.authenticated, 3);
            assert!(kit.engine.gives_way(OPERATOR));
            assert_eq!(kit.take(OPERATOR), ["closed"]);
            assert_eq!(kit.engine.authenticated, 2);
            assert!(!kit.engine.conns.contains_key(&OPERATOR));
            assert!(!kit.engine.gives_way(OPERATOR), "it is gone");
        }

        /// What waits is counted. It gets an answer when the kernel stops, and it is carried out
        /// when its client is gone (SPEC §8); only then the connection ends.
        #[test]
        fn what_waits_outlasts_its_connection_but_not_the_kernel() {
            for stops in [true, false] {
                let mut kit = Kit::over(one_swarm());
                kit.engine.closed(DRIVER);
                for id in [1, 2] {
                    let frame = serde_json::json!({"id": id, "method": "swarm.list",
                        "params": {}});
                    let frame = serde_json::to_vec(&frame).unwrap();
                    kit.engine.frame(OPERATOR, frame, Some(id));
                }
                assert_eq!(kit.engine.parked.len(), 2);
                if stops {
                    kit.engine.refuse_parked();
                    assert_eq!(kit.take(OPERATOR), ["internal", "internal"]);
                } else {
                    kit.engine.closed(OPERATOR);
                    assert_eq!(kit.engine.parked.len(), 2);
                    assert!(kit.engine.conns.contains_key(&OPERATOR));
                    for _ in 0..20 {
                        kit.turn();
                    }
                    assert!(!kit.engine.conns.contains_key(&OPERATOR));
                }
                assert!(kit.engine.parked.is_empty());
                assert_eq!(kit.engine.global.queued.load(Ordering::Acquire), 0);
            }
        }

        /// The service thread corrects a wait that the clock stretched before it takes
        /// the first message: here it ends at once, with no request and no timer pass.
        #[test]
        fn the_service_thread_starts_with_the_kernels_own_work() {
            use swarm_kernel_core::availability::{
                AvailabilityRecord, AvailabilityStore, AvailabilityWrite, OutageReason, OutageState,
            };
            use swarm_kernel_core::traits::WallMs;
            let mut kit = Kit::new();
            let now = WallMs(1_000_000);
            let record = AvailabilityRecord {
                swarm: SWARM.parse().unwrap(),
                member: "alice".parse().unwrap(),
                epoch: 1,
                state: OutageState::Unavailable,
                reason: OutageReason::Unknown,
                report: None,
                since: now,
                reported_at: now,
                retry_after_ms: Some(60_000),
                wait_end: Some(WallMs(u64::MAX >> 12)),
                probe: None,
            };
            let store = kit.engine.service.store_mut();
            store
                .write_availability(AvailabilityWrite {
                    swarm: record.swarm,
                    member: record.member.clone(),
                    expected: None,
                    next: Some(record.clone()),
                    deadlines: Vec::new(),
                    audit: Vec::new(),
                    at: now,
                })
                .unwrap();
            let (tx, rx) = mpsc::channel();
            drop(tx);
            kit.engine.service.start().unwrap();
            let report = run_engine(kit.engine, rx);
            let store = report.service.store();
            let stored = store
                .availability(&record.swarm, &record.member)
                .unwrap()
                .unwrap();
            assert!(stored.wait_end < record.wait_end, "{stored:?}");
        }

        /// SPEC §12.2: after a rotation or a revocation, an idle connection of that
        /// principal gets no event of any kind; the next tick closes it and its slot is
        /// free. The other connections go on as before. Revoking an operator also ends
        /// the principals created under it; rotating one does not.
        #[test]
        fn an_idle_connection_gets_no_events_and_is_closed() {
            type End = fn(&mut Kit, u64);
            let all = [OPERATOR, DRIVER, OBSERVER];
            let cases: [(&str, End, u64, &[u64]); 5] = [
                ("rotated operator", Kit::rotate, OPERATOR, &[OPERATOR]),
                ("rotated driver", Kit::rotate, DRIVER, &[DRIVER]),
                ("rotated observer", Kit::rotate, OBSERVER, &[OBSERVER]),
                ("revoked driver", Kit::revoke, DRIVER, &[DRIVER]),
                ("revoked operator", Kit::revoke, OPERATOR, &all),
            ];
            for (name, end, who, ended) in cases {
                let mut kit = Kit::new();
                kit.route_all(DRIVER);
                kit.engine.tick();
                for conn in all {
                    assert_eq!(kit.take(conn), events_of(conn), "{name}: {conn} before");
                }

                end(&mut kit, who);
                kit.route_all(DRIVER);
                for conn in all {
                    let want: &[&str] = if ended.contains(&conn) {
                        &[]
                    } else {
                        events_of(conn)
                    };
                    assert_eq!(kit.take(conn), want, "{name}: {conn} events");
                }

                kit.engine.tick();
                for conn in all {
                    let want: &[&str] = if ended.contains(&conn) {
                        &["closed"]
                    } else {
                        &[]
                    };
                    assert_eq!(kit.take(conn), want, "{name}: {conn} tick");
                }
                // A further tick before the reader task reports does not close it again.
                kit.engine.tick();
                for conn in ended {
                    assert!(kit.take(*conn).is_empty(), "{name}: {conn} closed twice");
                }
                // The reader task reports the closed connection; its slot is free then.
                for conn in ended {
                    kit.engine.closed(*conn);
                }
                let open = all.len().saturating_sub(ended.len());
                assert_eq!(kit.engine.authenticated, open, "{name}: slots");
            }
        }

        /// Lead #292: every caller the handshake authenticates carries its
        /// principal's current credential epoch (here 2, after a rotation), for each
        /// role, so the write fence's epoch-less cases are in-process callers only.
        /// The connection then answers a request after the next rotation with
        /// `unauthenticated` and closes.
        #[test]
        fn a_handshake_always_records_the_credential_epoch() {
            use swarm_kernel_core::traits::{PrincipalRef, PrincipalStore};
            use swarm_kernel_proto::b64;
            use swarm_kernel_proto::handshake::PrincipalKind;
            use swarm_kernel_server::auth::create_principal;
            let mut kit = Kit::new();
            let rng = SeededRandom::new(11);
            let store = kit.engine.service.store_mut();
            let op = create_principal(store, &rng, None, PrincipalKind::Operator, AT).unwrap();
            let PrincipalRef::Operator(op_id) = op.principal else {
                panic!("operator expected")
            };
            let drv =
                create_principal(store, &rng, Some(op_id), PrincipalKind::Driver, AT).unwrap();
            let obs =
                create_principal(store, &rng, Some(op_id), PrincipalKind::Observer, AT).unwrap();
            for (conn, role, version, issued) in [
                (20, "operator", "0.4", &op),
                (21, "driver", "0.4", &drv),
                (22, "observer", "0.4", &obs),
            ] {
                let token =
                    rotate_principal(kit.engine.service.store_mut(), &rng, &issued.principal, AT)
                        .unwrap()
                        .token;
                let epoch = kit
                    .engine
                    .service
                    .store()
                    .principal(&issued.principal)
                    .unwrap()
                    .unwrap()
                    .epoch;
                assert_eq!(epoch, 2, "{role}");
                let (out, received) = amsc::unbounded_channel();
                let shared = Arc::new(Shared {
                    authenticated: AtomicBool::new(false),
                    counts_unauthenticated: AtomicBool::new(false),
                    max_frame: AtomicU32::new(MAX_FRAME),
                    in_flight: Mutex::new(BTreeSet::new()),
                    partial: AtomicBool::new(false),
                    preauth_pending: AtomicBool::new(false),
                    out,
                    out_bytes: AtomicUsize::new(0),
                    closing: watch::Sender::new(false),
                    observer: Mutex::new(None),
                });
                kit.received.insert(conn, received);
                kit.engine.open(conn, shared);
                let hello = serde_json::json!({"id": 1, "method": "hello", "params": {
                    "versions": [version], "role": role,
                    "capabilities": if role == "observer" { &["ext.paseo"][..] } else { &[] },
                    "client_nonce": b64::encode(&[1; 32])}});
                kit.engine
                    .frame(conn, hello.to_string().into_bytes(), Some(1));
                let auth = serde_json::json!({"id": 2, "method": "auth",
                    "params": {"token": token}});
                kit.engine
                    .frame(conn, auth.to_string().into_bytes(), Some(2));
                let caller = kit.engine.conns[&conn].conn.caller().cloned();
                // From here on it pays for itself, not together with those without a login.
                let place = kit.engine.conns[&conn].place(conn);
                let pays = match issued.principal {
                    PrincipalRef::Operator(id) => Payer::Operator(id),
                    PrincipalRef::Driver(id) => Payer::Driver(id),
                    PrincipalRef::Observer(id) => Payer::Observer(id),
                    PrincipalRef::Session(_) => panic!("no session here"),
                };
                assert_eq!(place.payer, pays, "{role}");
                assert_eq!(
                    caller.map(|c| (c.principal, c.credential_epoch)),
                    Some((issued.principal, Some(2))),
                    "{role}"
                );
                // The hello and auth replies (results, which `take` does not read).
                let received = kit.received.get_mut(&conn).unwrap();
                let mut replies = 0;
                while let Ok(item) = received.try_recv() {
                    assert!(matches!(item, Out::Frame(_)), "{role}: closed");
                    replies += 1;
                }
                assert_eq!(replies, 2, "{role}");
            }
            // The epoch is checked: after one more rotation the operator's next
            // request is refused and its connection closes.
            rotate_principal(kit.engine.service.store_mut(), &rng, &op.principal, AT).unwrap();
            let request = br#"{"id":3,"method":"swarm.list","params":{}}"#;
            kit.engine.frame(20, request.to_vec(), Some(3));
            assert_eq!(kit.take(20), ["unauthenticated", "closed"]);
        }

        /// The new token's connection works while the old one ends.
        #[test]
        fn a_connection_with_the_new_token_goes_on() {
            let mut kit = Kit::new();
            kit.rotate(DRIVER);
            kit.connect(9, DRIVER, 2);
            kit.route_all(9);
            kit.engine.tick();
            assert_eq!(kit.take(DRIVER), ["closed"]);
            assert_eq!(kit.take(9), events_of(DRIVER));
        }

        /// A request that arrived before the tick is answered `unauthenticated`; the
        /// tick does not close the connection under it.
        #[test]
        fn a_request_in_flight_gets_its_answer_first() {
            let mut kit = Kit::new();
            kit.rotate(DRIVER);
            let shared = kit.engine.conns[&DRIVER].shared.clone();
            lock(&shared.in_flight).insert(7);
            kit.engine.tick();
            assert!(kit.take(DRIVER).is_empty());
            let request = br#"{"id":7,"method":"driver.lease","params":{}}"#;
            kit.engine.frame(DRIVER, request.to_vec(), Some(7));
            assert_eq!(kit.take(DRIVER), ["unauthenticated", "closed"]);
        }

        /// While a read fails for another reason than damage, nobody gets an event, and nobody loses
        /// the connection for it.
        #[test]
        fn a_credential_that_cannot_be_read_just_now_gets_no_events_and_stays() {
            let mut kit = Kit::new();
            kit.engine.service.store_mut().set_unread(true);
            kit.route_all(DRIVER);
            kit.engine.tick();
            for conn in [OPERATOR, DRIVER, OBSERVER] {
                assert!(
                    kit.take(conn).is_empty(),
                    "{conn} while nothing can be read"
                );
            }
            kit.engine.service.store_mut().set_unread(false);
            kit.route_all(DRIVER);
            for conn in [OPERATOR, DRIVER, OBSERVER] {
                assert_eq!(kit.take(conn), events_of(conn), "{conn} afterwards");
            }
        }

        /// A principal whose record cannot be read gets no event, and its idle connection
        /// closes with the next timer pass (SPEC §15.11).
        #[test]
        fn an_unreadable_credential_gets_no_events_and_closes() {
            let mut kit = Kit::new();
            kit.engine.service.store_mut().set_corrupt(true);
            kit.route_all(DRIVER);
            for conn in [OPERATOR, DRIVER, OBSERVER] {
                assert!(kit.take(conn).is_empty(), "{conn} events");
            }
            kit.engine.tick();
            for conn in [OPERATOR, DRIVER, OBSERVER] {
                assert_eq!(kit.take(conn), ["closed"], "{conn} tick");
            }
        }
    }
}
