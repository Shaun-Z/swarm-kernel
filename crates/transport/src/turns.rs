//! Whose request runs next (SPEC §8). Everybody who waits gets the same time, first between the
//! payers, then between the members of a Swarm, then between the connections of one of them. The
//! next one is always who has used the least.
//!
//! Nobody saves up time: whoever comes back begins where those who wait are. And nobody gets rid
//! of time that was used: it stays noted until the others have used as much, also without a
//! connection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use swarm_kernel_core::ids::{DriverId, MemberId, ObserverId, OperatorId, SwarmId};

mod ready;
use ready::Ready;

/// Who pays for a request.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Payer {
    /// All connections without a login together.
    Unknown,
    Operator(OperatorId),
    Driver(DriverId),
    Observer(ObserverId),
    /// All agents of a Swarm together.
    Swarm(SwarmId),
}

/// A connection, with who pays for it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Place {
    pub payer: Payer,
    /// The agent, whatever number of credentials and connections it has.
    pub member: Option<MemberId>,
    pub conn: u64,
}

/// So many payers, and so many members of all Swarms together, are remembered while they do not
/// wait. Those who wait have a connection each, so their number is limited too.
const PAYERS: usize = 1_024;
const MEMBERS: usize = 3_072;

/// The time that some have used, in microseconds.
#[derive(Clone, Debug)]
struct Used<K> {
    /// With whether it waits.
    times: BTreeMap<K, (u64, bool)>,
    /// The same in the order of the times: those who wait, and those who do not. So nothing that
    /// happens for each request has to look at all of them.
    waiting: BTreeSet<(u64, K)>,
    idle: BTreeSet<(u64, K)>,
    /// Where those who wait are: the time of the last one whose turn it was.
    now: u64,
    /// The most that was forgotten for want of room. Nobody knows any more whose it was, so
    /// everybody who is not noted begins there.
    forgotten: u64,
}

impl<K> Default for Used<K> {
    fn default() -> Self {
        Self {
            times: BTreeMap::new(),
            waiting: BTreeSet::new(),
            idle: BTreeSet::new(),
            now: 0,
            forgotten: 0,
        }
    }
}

impl<K: Clone + Ord> Used<K> {
    fn get(&self, k: &K) -> (u64, bool) {
        (self.times.get(k)).map_or((self.forgotten, false), |t| *t)
    }

    fn set(&mut self, k: &K, time: u64, waits: bool) {
        let new = (time, waits);
        let old = if let Some(t) = self.times.get_mut(k) {
            Some(std::mem::replace(t, new))
        } else {
            self.times.insert(k.clone(), new);
            None
        };
        if old == Some(new) {
            return;
        }
        let mut entry = (time, k.clone());
        if let Some((time, waits)) = old {
            entry.0 = time;
            self.order(waits).remove(&entry);
            entry.0 = new.0;
        }
        self.order(waits).insert(entry);
    }

    fn remove(&mut self, k: &K) {
        if let Some((time, waits)) = self.times.remove(k) {
            self.order(waits).remove(&(time, k.clone()));
        }
    }

    fn order(&mut self, waits: bool) -> &mut BTreeSet<(u64, K)> {
        if waits {
            &mut self.waiting
        } else {
            &mut self.idle
        }
    }

    fn comes(&mut self, k: &K) {
        let (time, waits) = self.get(k);
        if !waits {
            self.set(k, time.max(self.now), true);
        }
    }

    fn goes(&mut self, k: &K) {
        if let Some((time, true)) = self.times.get(k).copied() {
            self.set(k, time, false);
        }
    }

    fn next(&mut self) -> Option<K> {
        let (time, k) = self.waiting.first()?.clone();
        self.now = self.now.max(time);
        Some(k)
    }

    fn pays(&mut self, k: &K, time: u64) {
        let (old, waits) = self.get(k);
        // Something each time, so that turns that cost nothing go round too.
        let new = old.max(self.now).saturating_add(time.max(1));
        self.set(k, new, waits);
    }

    /// Forgets the idle one that has used the least. It makes no difference to one that the
    /// others have caught up with.
    fn forget(&mut self) -> Option<K> {
        let (time, k) = self.idle.pop_first()?;
        self.times.remove(&k);
        if time > self.now {
            self.forgotten = self.forgotten.max(time);
        }
        Some(k)
    }
}

/// Scheduling metadata for a queued request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Order {
    #[default]
    Ordinary,
    Behind,
    Stop,
}

/// What waits, in the order of its connection.
#[derive(Debug)]
pub(crate) struct Turns<T> {
    payers: Used<Payer>,
    /// Only of payers that are noted: whoever forgets one forgets its members too.
    members: BTreeMap<Payer, Used<Option<MemberId>>>,
    /// How many members each payer has noted, in this order, and all together.
    sizes: BTreeSet<(usize, Payer)>,
    noted: usize,
    conns: BTreeMap<(Payer, Option<MemberId>), Used<u64>>,
    /// With the number of each one in the order of arrival.
    queues: BTreeMap<Place, VecDeque<(u64, Order, T)>>,
    ready: Ready,
    blocked: BTreeSet<Place>,
    arrived: u64,
    /// Connections that go before the others of the same payer and member.
    first: BTreeSet<Place>,
}

impl<T> Default for Turns<T> {
    fn default() -> Self {
        Self {
            payers: Used::default(),
            members: BTreeMap::new(),
            sizes: BTreeSet::new(),
            noted: 0,
            conns: BTreeMap::new(),
            queues: BTreeMap::new(),
            ready: Ready::default(),
            blocked: BTreeSet::new(),
            arrived: 0,
            first: BTreeSet::new(),
        }
    }
}

impl<T> Turns<T> {
    #[cfg(test)]
    pub(crate) fn push(&mut self, place: &Place, what: T) {
        self.enqueue(place, Order::Ordinary, what);
    }

    pub(crate) fn enqueue(&mut self, place: &Place, order: Order, what: T) {
        let was_empty = !self.holds(place);
        self.arrived = self.arrived.saturating_add(1);
        self.queues
            .entry(place.clone())
            .or_default()
            .push_back((self.arrived, order, what));
        self.payers.comes(&place.payer);
        self.change(&place.payer, |members| members.comes(&place.member));
        let whose = (place.payer.clone(), place.member.clone());
        self.conns.entry(whose).or_default().comes(&place.conn);
        if was_empty {
            self.refresh(place);
        }
        self.tidy();
    }

    fn refresh(&mut self, place: &Place) {
        let whose = (place.payer.clone(), place.member.clone());
        let head = self
            .queues
            .get(place)
            .and_then(|q| q.front())
            .map(|(n, order, _)| {
                (
                    *n,
                    *order,
                    self.conns
                        .get(&whose)
                        .map_or(0, |used| used.get(&place.conn).0),
                )
            });
        self.ready.refresh(
            place,
            head,
            self.blocked.contains(place),
            self.payers.get(&place.payer).0,
            self.members
                .get(&place.payer)
                .map_or(0, |used| used.get(&place.member).0),
        );
    }

    /// Change whether requests may run on this connection, without changing their order.
    pub(crate) fn block(&mut self, place: &Place, blocked: bool) {
        let changed = if blocked {
            self.blocked.insert(place.clone())
        } else {
            self.blocked.remove(place)
        };
        if changed {
            self.refresh(place);
        }
    }

    pub(crate) fn take_turn(&mut self) -> Option<(Place, u64, Order, T)> {
        let (place, rank) = self.ready.next()?;
        let (arrival, order, what) = self.queues.get_mut(&place)?.pop_front()?;
        if let Some(rank) = rank {
            self.advance(&place, rank);
        }
        if self.queues.get(&place).is_none_or(VecDeque::is_empty) {
            self.empty(&place);
        }
        self.refresh(&place);
        Some((place, arrival, order, what))
    }

    /// Return a ready parked stop to the front with its original arrival number.
    pub(crate) fn wake_stop(&mut self, place: &Place, arrival: u64, what: T) {
        self.queues
            .entry(place.clone())
            .or_default()
            .push_front((arrival, Order::Stop, what));
        self.payers.comes(&place.payer);
        self.change(&place.payer, |members| members.comes(&place.member));
        let whose = (place.payer.clone(), place.member.clone());
        self.conns.entry(whose).or_default().comes(&place.conn);
        self.blocked.remove(place);
        self.refresh(place);
        self.tidy();
    }

    pub(crate) fn stop_has_debt_without_ordinary(&self) -> bool {
        self.ready.stop_has_debt_without_ordinary()
    }

    /// Charge a stop attempt or ordinary work towards the next stop.
    pub(crate) fn worked(&mut self, payer: &Payer, order: Order, time: u64) {
        self.ready.worked(payer, order, time);
        if order == Order::Stop && !self.payers.times.contains_key(payer) {
            self.ready.forget(payer);
        }
    }

    fn advance(&mut self, place: &Place, rank: u64) {
        self.payers.now = self.payers.now.max(self.payers.get(&place.payer).0);
        if let Some(members) = self.members.get_mut(&place.payer) {
            members.now = members.now.max(members.get(&place.member).0);
        }
        if let Some(conns) = self
            .conns
            .get_mut(&(place.payer.clone(), place.member.clone()))
        {
            conns.now = conns.now.max(rank);
        }
    }

    /// The next one. Its time has to be noted with [`Self::pays`] before the one after it.
    pub(crate) fn pop(&mut self) -> Option<(Place, T)> {
        self.pop_after_older(|_| false)
    }

    /// The same, but one that `waits` comes behind everything older of the same payer and member,
    /// on any of their connections. An older one runs in its place, so its turn is not lost.
    ///
    /// What comes later does not hold it up: the oldest of them waits for none.
    pub(crate) fn pop_after_older(&mut self, waits: impl Fn(&T) -> bool) -> Option<(Place, T)> {
        let payer = self.payers.next()?;
        let member = self.members.get_mut(&payer)?.next()?;
        let whose = (payer, member);
        let conns = self.conns.get_mut(&whose)?;
        let conn = conns.next()?;
        let (payer, member) = whose;
        let at = |conn| Place {
            payer: payer.clone(),
            member: member.clone(),
            conn,
        };
        let mut place = at(conn);
        if conns.waiting.len() > 1 {
            let came = |p: &Place| self.queues.get(p)?.front().map(|(n, _, _)| *n);
            let oldest = (conns.waiting.iter().map(|(_, c)| at(*c)))
                .min_by_key(|p| came(p).unwrap_or(u64::MAX))?;
            if oldest != place && waits(&self.queues.get(&place)?.front()?.2) {
                place = oldest;
            }
        }
        let queue = self.queues.get_mut(&place)?;
        let (_, _, what) = queue.pop_front()?;
        if queue.is_empty() {
            self.empty(&place);
        }
        self.refresh(&place);
        Some((place, what))
    }

    /// `time` microseconds were spent for `place`, also when it has no connection any more.
    pub(crate) fn pays(&mut self, place: &Place, time: u64) {
        self.payers.pays(&place.payer, time);
        self.change(&place.payer, |members| members.pays(&place.member, time));
        let whose = (place.payer.clone(), place.member.clone());
        if let Some(conns) = self.conns.get_mut(&whose)
            && conns.times.contains_key(&place.conn)
            && !self.first.contains(place)
        {
            conns.pays(&place.conn, time);
        }
        self.refresh(place);
        self.tidy();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn all(&self) -> impl Iterator<Item = &T> {
        self.queues.values().flatten().map(|(_, _, what)| what)
    }

    /// Whether something of this connection waits.
    pub(crate) fn holds(&self, place: &Place) -> bool {
        self.queues.contains_key(place)
    }

    /// The client of `place` is gone. What it still has waiting comes before the other connections
    /// of the same payer and member: one of them may be its next one, and rely on that.
    pub(crate) fn goes_first(&mut self, place: &Place) {
        if !self.holds(place) {
            return;
        }
        self.first.insert(place.clone());
        let whose = (place.payer.clone(), place.member.clone());
        if let Some(conns) = self.conns.get_mut(&whose) {
            conns.set(&place.conn, 0, true);
        }
        self.refresh(place);
    }

    /// The connection has closed: what it still had waiting.
    pub(crate) fn close(&mut self, place: &Place) -> VecDeque<T> {
        let left = self.queues.get_mut(place).map(std::mem::take);
        self.empty(place);
        self.first.remove(place);
        self.blocked.remove(place);
        let whose = (place.payer.clone(), place.member.clone());
        if let Some(conns) = self.conns.get_mut(&whose) {
            conns.remove(&place.conn);
            if conns.times.is_empty() {
                self.conns.remove(&whose);
            }
        }
        self.refresh(place);
        left.unwrap_or_default()
            .into_iter()
            .map(|(_, _, w)| w)
            .collect()
    }

    /// Nothing of `place` waits any more.
    fn empty(&mut self, place: &Place) {
        self.queues.remove(place);
        let whose = (place.payer.clone(), place.member.clone());
        let Some(conns) = self.conns.get_mut(&whose) else {
            return;
        };
        conns.goes(&place.conn);
        if !conns.waiting.is_empty() {
            return;
        }
        let Some(members) = self.members.get_mut(&place.payer) else {
            return;
        };
        members.goes(&place.member);
        if members.waiting.is_empty() {
            self.payers.goes(&place.payer);
        }
    }

    /// Changes the members of `payer`, and what is counted of them.
    fn change(&mut self, payer: &Payer, change: impl FnOnce(&mut Used<Option<MemberId>>)) {
        let used = self.members.entry(payer.clone()).or_default();
        let before = used.times.len();
        change(used);
        let after = used.times.len();
        if before != after {
            self.sizes.remove(&(before, payer.clone()));
            self.sizes.insert((after, payer.clone()));
            self.noted = self.noted.saturating_sub(before).saturating_add(after);
        }
    }

    /// Keeps the tables at their size. A request adds one payer and one member at most, so this
    /// has as little to do each time.
    ///
    /// A payer that is forgotten gains nothing: it begins again at the time that it had, or later.
    /// Its members gain what each of them had used after its last turn, and only against the
    /// others of the same Swarm. None of them waits then.
    fn tidy(&mut self) {
        while self.payers.times.len() > PAYERS
            && let Some(payer) = self.payers.forget()
        {
            self.ready.forget(&payer);
            let members = self.members.remove(&payer).map_or(0, |u| u.times.len());
            self.sizes.remove(&(members, payer));
            self.noted = self.noted.saturating_sub(members);
        }
        // The Swarm with the most is the one that gives way.
        while self.noted > MEMBERS
            && let Some((most, payer)) = self.sizes.last().cloned()
        {
            self.change(&payer, |members| {
                members.forget();
            });
            if self.sizes.last() == Some(&(most, payer)) {
                // All of them wait, so each has a connection.
                break;
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // small numbers of the test itself
mod tests {
    use super::*;

    fn swarm(n: u128) -> Payer {
        Payer::Swarm(SwarmId::from_u128(n))
    }

    fn at(payer: Payer, member: Option<&str>, conn: u64) -> Place {
        Place {
            payer,
            member: member.map(|m| m.parse().expect("member")),
            conn,
        }
    }

    /// Runs the next one, which costs `cost`.
    fn run<T>(turns: &mut Turns<T>, cost: u64) -> Option<(Place, T)> {
        let (place, what) = turns.pop()?;
        turns.pays(&place, cost);
        Some((place, what))
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % n
        }
    }

    /// By the verifier. The tables forget only those who do not wait: when more wait at once than
    /// there is room for, each of them still gets its turn.
    #[test]
    fn nobody_who_waits_is_forgotten() {
        let payers = PAYERS + 50;
        let many: Vec<Place> = (1..=payers)
            .map(|n| {
                let n = u64::try_from(n).expect("small");
                at(swarm(u128::from(n)), Some("a"), n)
            })
            .collect();
        let members = MEMBERS + 50;
        let one: Vec<Place> = (1..=members)
            .map(|n| {
                let name = format!("m{n}");
                at(swarm(1), Some(&name), u64::try_from(n).expect("small"))
            })
            .collect();
        for places in [many, one] {
            let mut turns = Turns::default();
            for place in &places {
                turns.push(place, place.conn);
            }
            let mut came: Vec<u64> = std::iter::from_fn(|| run(&mut turns, 10).map(|(_, n)| n))
                .take(places.len() + 1)
                .collect();
            came.sort_unstable();
            let all: Vec<u64> = places.iter().map(|p| p.conn).collect();
            assert!(came == all, "{} of {} came", came.len(), all.len());
            assert!(turns.is_empty());
        }
    }

    /// Everything comes once and in the order of its connection, and in the meantime nobody who
    /// waits falls behind another payer by more than one request.
    #[test]
    fn nobody_who_waits_falls_behind() {
        const MOST: u64 = 100;
        for seed in 1..=300_u64 {
            let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut turns = Turns::default();
            let places: Vec<Place> = (0..12)
                .map(|n| {
                    let member = ["a", "b", "c"][usize::try_from(n % 3).expect("small")];
                    match n {
                        0 | 1 => at(Payer::Operator(OperatorId::from_u128(1)), None, n),
                        2 => at(Payer::Driver(DriverId::from_u128(1)), None, n),
                        3 => at(Payer::Unknown, None, n),
                        _ => at(swarm(u128::from(n / 5)), Some(member), n),
                    }
                })
                .collect();
            let mut open: Vec<VecDeque<u64>> = vec![VecDeque::new(); places.len()];
            // What each payer has used since it began to wait, beside each other one that waits.
            let mut behind: BTreeMap<(Payer, Payer), u64> = BTreeMap::new();
            for step in 0..600_u64 {
                if random.below(5) < 2 {
                    let n = usize::try_from(random.below(12)).expect("small");
                    turns.push(&places[n], step);
                    open[n].push_back(step);
                    continue;
                }
                let cost = 1 + random.below(MOST);
                let waiting: BTreeSet<Payer> = (places.iter().zip(&open))
                    .filter(|(_, o)| !o.is_empty())
                    .map(|(p, _)| p.payer.clone())
                    .collect();
                let Some((place, what)) = run(&mut turns, cost) else {
                    assert!(waiting.is_empty(), "{seed}: somebody waits for ever");
                    continue;
                };
                let n = usize::try_from(place.conn).expect("small");
                assert_eq!(open[n].pop_front(), Some(what), "{seed}: order");
                // Since both wait: how much more the one has used than the other.
                behind.retain(|(a, b), _| waiting.contains(a) && waiting.contains(b));
                for other in waiting.iter().filter(|o| **o != place.payer) {
                    let more = behind
                        .entry((place.payer.clone(), other.clone()))
                        .or_default();
                    *more += cost;
                    assert!(*more <= 2 * MOST, "{seed}: {:?} {more}", place.payer);
                    let less = behind
                        .entry((other.clone(), place.payer.clone()))
                        .or_default();
                    *less = less.saturating_sub(cost);
                }
            }
            for (place, open) in places.iter().zip(open) {
                assert_eq!(turns.close(place), open, "{seed}: what is left");
            }
            assert!(turns.pop().is_none());
        }
    }

    /// One that has to wait for older ones runs behind all of them, whatever each connection has
    /// used and which of them is closed, and before most of what comes later on another one.
    #[test]
    fn what_waits_for_older_ones_runs_behind_them() {
        for seed in 1..=300_u64 {
            let mut random = Random(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut turns = Turns::default();
            let driver = |n| at(Payer::Driver(DriverId::from_u128(1)), None, n);
            let mut open: BTreeMap<u64, bool> = BTreeMap::new();
            for n in 0..400_u64 {
                if random.below(5) < 2 {
                    let waits = random.below(4) == 0;
                    turns.push(&driver(random.below(4)), (n, waits));
                    open.insert(n, waits);
                } else if random.below(20) == 0 {
                    turns.goes_first(&driver(random.below(4)));
                } else if let Some((place, (n, waits))) = turns.pop_after_older(|w| w.1) {
                    assert_eq!(open.remove(&n), Some(waits), "{seed}");
                    let older = open.range(..n).next();
                    assert!(!waits || older.is_none(), "{seed}: {n} before {older:?}");
                    turns.pays(&place, 1 + random.below(100));
                } else {
                    assert!(open.is_empty(), "{seed}: somebody waits for ever");
                }
            }
        }
        // Another connection that never pauses does not hold it up.
        let mut turns = Turns::default();
        let driver = |n| at(Payer::Driver(DriverId::from_u128(1)), None, n);
        for n in 0..8 {
            turns.push(&driver(1), n == 100);
        }
        turns.push(&driver(2), true);
        let mut before = 0;
        while let Some((place, waits)) = turns.pop_after_older(|w| *w) {
            turns.pays(&place, 10);
            if waits {
                break;
            }
            before += 1;
            turns.push(&driver(1), false);
        }
        assert_eq!(before, 8);
    }

    /// What `greedy` does gets no more than the same time as a payer that always waits.
    fn shares(mut greedy: impl FnMut(&mut Turns<bool>, u64)) {
        let mut turns = Turns::default();
        let modest = at(Payer::Operator(OperatorId::from_u128(1)), None, 1);
        let (mut mine, mut theirs) = (0, 0);
        for step in 0..3_000 {
            greedy(&mut turns, step);
            turns.push(&modest, true);
            let (_, me) = run(&mut turns, 10).expect("somebody waits");
            *(if me { &mut mine } else { &mut theirs }) += 1;
        }
        assert!(theirs <= mine + 2, "{theirs} beside {mine}");
    }

    /// More connections, more members, or a new connection each time are no more time.
    #[test]
    fn nothing_that_one_swarm_does_gives_it_more() {
        shares(|turns, step| {
            turns.push(&at(swarm(1), Some("a"), 100 + step % 40), false);
        });
        shares(|turns, step| {
            let member = format!("m{}", step % 200);
            turns.push(&at(swarm(1), Some(&member), 100 + step), false);
        });
        shares(|turns, step| {
            if step > 0 {
                turns.close(&at(swarm(1), Some("a"), 99 + step));
            }
            turns.push(&at(swarm(1), Some("a"), 100 + step), false);
        });
    }

    /// The members of a Swarm share its time, whatever number of connections one has.
    #[test]
    fn the_members_of_a_swarm_share_its_time() {
        let mut turns = Turns::default();
        let mut ran = BTreeMap::new();
        for step in 0..3_000 {
            turns.push(&at(swarm(1), Some("a"), 1), ());
            turns.push(&at(swarm(1), Some("b"), 2 + step % 30), ());
            let (place, ()) = run(&mut turns, 10).expect("somebody waits");
            *ran.entry(place.member).or_insert(0) += 1;
        }
        let ran: Vec<i32> = ran.into_values().collect();
        assert_eq!(ran, [1_500, 1_500]);
    }

    /// Whoever comes back after a long pause gets no more than those who waited, and somebody new
    /// waits for one request of each of the others at most.
    #[test]
    fn a_pause_saves_no_time() {
        let mut turns = Turns::default();
        let [busy, back] = [1, 2].map(|n| at(swarm(n), Some("a"), u64::try_from(n).expect("id")));
        turns.push(&back, 0);
        run(&mut turns, 10);
        for step in 0..1_000 {
            turns.push(&busy, step);
            run(&mut turns, 1_000);
        }
        let mut order = Vec::new();
        for step in 0..10 {
            turns.push(&busy, step);
            turns.push(&back, step);
        }
        while let Some((place, _)) = run(&mut turns, 10) {
            order.push(place.conn);
        }
        let first: Vec<usize> = [1, 2]
            .map(|c| order.iter().position(|o| *o == c).expect("ran"))
            .into();
        // `busy` still has its last long request noted, so `back` goes first, and only then.
        assert_eq!(first[1], 0);
        assert_eq!(order.len(), 20);
    }

    /// The table is full of others, so somebody is forgotten. That gives nobody a turn earlier.
    #[test]
    fn whoever_is_forgotten_gains_nothing() {
        let mut turns = Turns::default();
        let greedy = at(swarm(1), Some("a"), 1);
        let modest = at(swarm(2), Some("a"), 2);
        turns.push(&modest, 0);
        turns.push(&greedy, 0);
        run(&mut turns, 10);
        run(&mut turns, 1_000_000);
        let owes = turns.payers.get(&greedy.payer).0;
        // Each of these is new and has used even more.
        for n in 0..5_000_u64 {
            let other = at(swarm(u128::from(n) + 10), Some("a"), n + 10);
            turns.push(&other, 0);
            run(&mut turns, 2_000_000);
            turns.close(&other);
            assert!(turns.payers.times.len() <= PAYERS);
            assert!(turns.members.len() <= PAYERS + MEMBERS);
        }
        assert!(!turns.payers.times.contains_key(&greedy.payer), "no test");
        turns.push(&greedy, 0);
        assert!(turns.payers.get(&greedy.payer).0 >= owes);
    }

    /// The same for the members of a Swarm.
    #[test]
    fn many_members_take_a_limited_room() {
        let mut turns = Turns::default();
        turns.push(&at(swarm(1), Some("waits"), 1), 0);
        for n in 0..5_000_u64 {
            let member = format!("m{n}");
            let place = at(swarm(1), Some(&member), n + 10);
            turns.push(&place, 0);
            run(&mut turns, 1_000 + n % 7);
            turns.close(&place);
        }
        let known: usize = turns.members.values().map(|u| u.times.len()).sum();
        assert!(known <= MEMBERS, "{known}");
    }

    /// What the order adds to a request, when nobody else waits and beside many others.
    #[test]
    #[ignore = "a measurement"]
    fn the_time_of_a_turn() {
        for others in [0, 60] {
            let mut turns = Turns::default();
            for n in 0..others {
                turns.push(&at(swarm(u128::from(n) + 2), Some("a"), n + 10), 0);
            }
            let place = at(swarm(1), Some("somebody"), 1);
            let mut times: Vec<u128> = (0..15)
                .map(|_| {
                    let began = std::time::Instant::now();
                    for n in 0..100_000 {
                        turns.push(&place, n);
                        let (place, what) = run(&mut turns, 10).expect("somebody waits");
                        if place.conn != 1 {
                            turns.push(&place, what);
                        }
                    }
                    began.elapsed().as_nanos() / 100_000
                })
                .collect();
            times.sort_unstable();
            println!("MEASURED {others} others: {times:?} ns");
            assert!(turns.pop().is_some() || others == 0);
        }
    }

    impl<K: Clone + Ord + std::fmt::Debug> Used<K> {
        fn fits(&self) {
            let of = |waits: bool| {
                (self.times.iter())
                    .filter(move |(_, (_, w))| *w == waits)
                    .map(|(k, (t, _))| (*t, k.clone()))
                    .collect::<BTreeSet<_>>()
            };
            assert_eq!(self.waiting, of(true));
            assert_eq!(self.idle, of(false));
        }
    }

    impl<T> Turns<T> {
        /// Everything that is noted twice says the same, and nothing is beyond its room.
        fn fits(&self) {
            self.payers.fits();
            self.members.values().for_each(Used::fits);
            self.conns.values().for_each(Used::fits);
            let sizes = (self.members.iter()).map(|(p, u)| (u.times.len(), p.clone()));
            assert_eq!(self.sizes, sizes.collect());
            let noted = self.members.values().map(|u| u.times.len()).sum::<usize>();
            assert_eq!(self.noted, noted);
            assert!(noted <= MEMBERS && self.payers.times.len() <= PAYERS);
            // Whoever waits is noted at each level.
            let known = |p: &&Payer| self.payers.times.contains_key(p);
            assert_eq!(
                self.members.keys().filter(known).count(),
                self.members.len()
            );
            for place in self.queues.keys() {
                assert!(self.payers.get(&place.payer).1);
                assert!(self.members[&place.payer].get(&place.member).1);
            }
        }
    }

    /// Random histories with many more payers and members than there is room for.
    #[test]
    fn the_tables_say_the_same_and_keep_their_size() {
        for seed in 1..=4 {
            let mut r = Random(seed);
            let mut turns = Turns::default();
            let mut open: Vec<Place> = Vec::new();
            let (mut last, mut most) = (0, (0, 0));
            for step in 0..20_000 {
                match r.below(8) {
                    what @ (0 | 1 | 5) if open.len() < 64 => {
                        last += 1;
                        // Few Swarms with many members, or many with few.
                        let (swarms, members) = [(3, 3_000), (3_000, 3)][(seed % 2) as usize];
                        let member = format!("m{}", r.below(members));
                        let place = match r.below(4) {
                            0 => at(Payer::Driver(DriverId::from_u128(last.into())), None, last),
                            _ => at(swarm(r.below(swarms).into()), Some(&member), last),
                        };
                        turns.push(&place, ());
                        if what == 5 {
                            // It has one request, and is gone.
                            turns.goes_first(&place);
                            while turns.holds(&place) {
                                run(&mut turns, r.below(500));
                            }
                            turns.close(&place);
                        } else {
                            open.push(place);
                        }
                    }
                    2 if !open.is_empty() => {
                        let place = open.swap_remove(r.below(open.len() as u64) as usize);
                        turns.goes_first(&place);
                        if r.below(2) == 0 {
                            turns.close(&place);
                        } else {
                            // Its requests run first. Then it ends.
                            while turns.holds(&place) {
                                run(&mut turns, r.below(500));
                            }
                            turns.close(&place);
                        }
                        // What it left to settle costs time without a connection.
                        turns.pays(&place, r.below(900));
                    }
                    3 | 4 if !open.is_empty() => {
                        let place = &open[r.below(open.len() as u64) as usize];
                        turns.push(place, ());
                    }
                    _ => {
                        run(&mut turns, r.below(700));
                    }
                }
                most = (
                    most.0.max(turns.noted),
                    most.1.max(turns.payers.times.len()),
                );
                if step % 200 == 0 {
                    turns.fits();
                }
            }
            assert!(most.0 == MEMBERS || most.1 == PAYERS, "no test: {most:?}");
        }
    }

    /// By the verifier: requests too short for the clock go round as well.
    #[test]
    fn requests_that_take_no_time_go_round() {
        let mut turns = Turns::default();
        for payer in 1..=3 {
            for n in 0..10 {
                turns.push(&at(swarm(payer), Some("a"), 1), n);
            }
        }
        let order: Vec<_> = (0..9).filter_map(|_| run(&mut turns, 0)).collect();
        for payer in 1..=3 {
            let of = order.iter().filter(|(p, _)| p.payer == swarm(payer));
            assert_eq!(of.count(), 3);
        }
    }

    /// By the verifier, a measurement: what a request costs when more payers were seen than the
    /// table holds, and how long somebody waits after one long request.
    #[test]
    #[ignore = "a measurement"]
    fn the_order_beyond_its_room() {
        for seen in [100_u64, 1_000, 1_100, 2_000, 3_000, 4_000] {
            for kind in ["drivers", "swarms with 3 members", "members of one swarm"] {
                let mut turns = Turns::default();
                let place = |n: u64| match kind {
                    "drivers" => at(Payer::Driver(DriverId::from_u128(n.into())), None, n),
                    "members of one swarm" => at(swarm(1), Some(&format!("m{n}")), n),
                    _ => at(swarm((n / 3).into()), Some(&format!("m{}", n % 3)), n),
                };
                for n in 0..seen {
                    let p = place(n);
                    turns.push(&p, 0);
                    run(&mut turns, 30);
                    turns.close(&p);
                }
                let began = std::time::Instant::now();
                for n in 0..2_000 {
                    let p = place(seen + n % 4);
                    turns.push(&p, 0);
                    run(&mut turns, 30);
                }
                let each = began.elapsed().as_nanos() / 2_000;
                println!(
                    "MEASURED {seen} {kind}: {each} ns, {} tables",
                    turns.members.len()
                );
            }
        }
        for others in [1_u64, 8, 60] {
            let mut turns = Turns::default();
            let me = at(Payer::Operator(OperatorId::from_u128(1)), None, 1);
            for n in 0..others {
                turns.push(&at(swarm(n.into()), Some("m"), 10 + n), 0);
            }
            turns.push(&me, 0);
            let (mut waited, mut first) = (0, true);
            loop {
                let (place, _) = turns.pop().unwrap();
                let mine = place == me;
                let cost = if mine { 600_000 } else { 100 };
                turns.pays(&place, cost);
                turns.push(&place, 0);
                if mine && !first {
                    break;
                }
                first &= !mine;
                waited = if mine { 0 } else { waited + cost };
            }
            println!("MEASURED {others} others: {} ms", waited / 1_000);
        }
    }
}
