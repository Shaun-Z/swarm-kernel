//! Whose request runs next (SPEC §8). Everybody who waits gets the same time, first between the
//! payers, then between the members of a Swarm, then between the connections of one of them. The
//! next one is always who has used the least.
//!
//! Nobody saves up time: whoever comes back begins where those who wait are. And nobody gets rid
//! of time that was used: it stays noted until the others have used as much, also without a
//! connection.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use swarm_kernel_core::ids::{DriverId, MemberId, ObserverId, OperatorId, SwarmId};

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
    times: BTreeMap<K, u64>,
    waiting: BTreeSet<(u64, K)>,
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
            now: 0,
            forgotten: 0,
        }
    }
}

impl<K: Clone + Ord> Used<K> {
    fn time(&self, k: &K) -> u64 {
        self.times.get(k).map_or(self.forgotten, |t| *t)
    }

    fn waits(&self, k: &K) -> bool {
        self.waiting.contains(&(self.time(k), k.clone()))
    }

    fn comes(&mut self, k: &K) {
        if !self.waits(k) {
            let from = self.time(k).max(self.now);
            self.times.insert(k.clone(), from);
            self.waiting.insert((from, k.clone()));
        }
    }

    fn goes(&mut self, k: &K) {
        self.waiting.remove(&(self.time(k), k.clone()));
    }

    fn next(&mut self) -> Option<K> {
        let (time, k) = self.waiting.first()?.clone();
        self.now = self.now.max(time);
        Some(k)
    }

    fn pays(&mut self, k: &K, time: u64) {
        let waits = self.waits(k);
        let old = self.time(k);
        // Something each time, so that turns that cost nothing go round too.
        let new = old.max(self.now).saturating_add(time.max(1));
        self.times.insert(k.clone(), new);
        if waits {
            self.waiting.remove(&(old, k.clone()));
            self.waiting.insert((new, k.clone()));
        }
    }

    /// Forgets whom it makes no difference to, and beyond `room` the one that has used the least.
    fn tidy(&mut self, room: usize) {
        if self.times.len() <= room {
            return;
        }
        let (now, waiting) = (self.now, &self.waiting);
        let idle = |k: &K, t: u64| !waiting.contains(&(t, k.clone()));
        self.times.retain(|k, t| *t > now || !idle(k, *t));
        while self.times.len() > room {
            let least = (self.times.iter())
                .filter(|(k, t)| idle(k, **t))
                .min_by_key(|(_, t)| **t);
            let Some((k, t)) = least.map(|(k, t)| (k.clone(), *t)) else {
                return;
            };
            self.times.remove(&k);
            self.forgotten = self.forgotten.max(t);
        }
    }
}

/// What waits, in the order of its connection.
#[derive(Debug)]
pub(crate) struct Turns<T> {
    payers: Used<Payer>,
    members: BTreeMap<Payer, Used<Option<MemberId>>>,
    conns: BTreeMap<(Payer, Option<MemberId>), Used<u64>>,
    queues: BTreeMap<Place, VecDeque<T>>,
    /// Connections that go before the others of the same payer and member.
    first: BTreeSet<Place>,
}

impl<T> Default for Turns<T> {
    fn default() -> Self {
        Self {
            payers: Used::default(),
            members: BTreeMap::new(),
            conns: BTreeMap::new(),
            queues: BTreeMap::new(),
            first: BTreeSet::new(),
        }
    }
}

impl<T> Turns<T> {
    pub(crate) fn push(&mut self, place: &Place, what: T) {
        self.queues
            .entry(place.clone())
            .or_default()
            .push_back(what);
        self.payers.comes(&place.payer);
        let members = self.members.entry(place.payer.clone()).or_default();
        members.comes(&place.member);
        let whose = (place.payer.clone(), place.member.clone());
        self.conns.entry(whose).or_default().comes(&place.conn);
        self.tidy();
    }

    /// The next one. Its time has to be noted with [`Self::pays`] before the one after it.
    pub(crate) fn pop(&mut self) -> Option<(Place, T)> {
        let payer = self.payers.next()?;
        let member = self.members.get_mut(&payer)?.next()?;
        let whose = (payer, member);
        let conn = self.conns.get_mut(&whose)?.next()?;
        let (payer, member) = whose;
        let place = Place {
            payer,
            member,
            conn,
        };
        let queue = self.queues.get_mut(&place)?;
        let what = queue.pop_front()?;
        if queue.is_empty() {
            self.empty(&place);
        }
        Some((place, what))
    }

    /// `time` microseconds were spent for `place`, also when it has no connection any more.
    pub(crate) fn pays(&mut self, place: &Place, time: u64) {
        self.payers.pays(&place.payer, time);
        let members = self.members.entry(place.payer.clone()).or_default();
        members.pays(&place.member, time);
        let whose = (place.payer.clone(), place.member.clone());
        if let Some(conns) = self.conns.get_mut(&whose)
            && conns.times.contains_key(&place.conn)
            && !self.first.contains(place)
        {
            conns.pays(&place.conn, time);
        }
        self.tidy();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.queues.is_empty()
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
            conns.goes(&place.conn);
            conns.times.insert(place.conn, 0);
            conns.waiting.insert((0, place.conn));
        }
    }

    /// The connection has closed: what it still had waiting.
    pub(crate) fn close(&mut self, place: &Place) -> VecDeque<T> {
        let left = self.queues.get_mut(place).map(std::mem::take);
        self.empty(place);
        self.first.remove(place);
        let whose = (place.payer.clone(), place.member.clone());
        if let Some(conns) = self.conns.get_mut(&whose) {
            conns.times.remove(&place.conn);
            if conns.times.is_empty() {
                self.conns.remove(&whose);
            }
        }
        left.unwrap_or_default()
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

    fn tidy(&mut self) {
        self.payers.tidy(PAYERS);
        if self.members.len() > PAYERS {
            // Not while a member still has time noted that the others have not used.
            let known = &self.payers.times;
            (self.members)
                .retain(|p, u| known.contains_key(p) || u.times.values().any(|t| *t > u.now));
        }
        let all = |m: &BTreeMap<Payer, Used<_>>| m.values().map(|u| u.times.len()).sum::<usize>();
        if all(&self.members) <= MEMBERS {
            return;
        }
        // The Swarm with the most is the one that gives way.
        let most = (self.members.iter()).max_by_key(|(_, u)| u.times.len());
        let most = most.map(|(p, u)| (p.clone(), u.times.len()));
        if let Some((payer, len)) = most
            && let Some(used) = self.members.get_mut(&payer)
        {
            used.tidy(len.saturating_sub(1));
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
        let owes = turns.payers.time(&greedy.payer);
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
        assert!(turns.payers.time(&greedy.payer) >= owes);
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
}
