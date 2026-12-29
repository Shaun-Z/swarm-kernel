//! Who may hold a connection after the login (SPEC §8), and which agent gives up one that rests
//! when somebody else needs it.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use swarm_kernel_core::credential::{CONNECTIONS_PER_CREDENTIAL, RESERVED_CONNECTIONS};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::PrincipalRef;

use crate::Limits;
use crate::turns::{Payer, Place};

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rules {
    pub all: usize,
    /// Of `all`: only operators with fewer than [`FEW`] get in when no more are free.
    pub kept: usize,
    /// Of all agents together.
    pub agents: usize,
    /// Agents do not have to give way to others below that.
    pub agents_keep: usize,
    /// Of one operator, and of one driver without those that are attached.
    pub principal: usize,
    pub observer: usize,
    pub credential: usize,
    /// So long an agent keeps a connection without work, whoever wants it.
    pub rest: Duration,
}

/// An operator with fewer connections gets one of the kept ones: the UI holds one all the time,
/// and `Stop All` and the CLI of the user come with the same principal.
const FEW: usize = 3;
/// At most so many places wait for Swarms without a connection.
const LONELY: usize = 8;

/// An open connection.
#[derive(Clone, Debug)]
pub(crate) struct Seat {
    pub principal: PrincipalRef,
    /// The number of the connection, its Swarm when it is an agent, and its member.
    pub place: Place,
    /// It is the attachment of a driver.
    pub attached: bool,
    /// `None` while it has work.
    pub rests: Option<Rest>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Rest {
    /// Since its login or its last answer.
    pub since: Duration,
    /// It has had a request.
    pub asked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Free,
    /// This connection has to be closed for it.
    For(u64),
    /// No place, and which limit says so.
    Full(&'static str),
}

/// What the rules need to know of the Swarms.
pub(crate) trait Swarms {
    /// The kernel serves it.
    fn has_authority(&self, swarm: &SwarmId) -> bool;
    /// How many others than `but` the kernel serves, counted up to `most`.
    fn others(&self, but: &BTreeSet<SwarmId>, most: usize) -> usize;
}

fn swarm(place: &Place) -> Option<SwarmId> {
    match place.payer {
        Payer::Swarm(s) => Some(s),
        _ => None,
    }
}

/// How many connections each Swarm and each member has.
struct Counts<'a> {
    swarms: BTreeMap<SwarmId, usize>,
    members: BTreeMap<(SwarmId, Option<&'a MemberId>), usize>,
}

impl<'a> Counts<'a> {
    fn of(seats: &'a [Seat]) -> Self {
        let (mut swarms, mut members) = (BTreeMap::new(), BTreeMap::new());
        for (s, place) in seats
            .iter()
            .filter_map(|s| Some((swarm(&s.place)?, &s.place)))
        {
            let n: &mut usize = swarms.entry(s).or_default();
            *n = n.saturating_add(1);
            let n: &mut usize = members.entry((s, place.member.as_ref())).or_default();
            *n = n.saturating_add(1);
        }
        Self { swarms, members }
    }

    /// Of the Swarm and of the member.
    fn at(&self, place: &Place) -> (usize, usize) {
        let Some(s) = swarm(place) else {
            return (0, 0);
        };
        let of = |n: Option<&usize>| n.copied().unwrap_or(0);
        let member = (s, place.member.as_ref());
        (of(self.swarms.get(&s)), of(self.members.get(&member)))
    }
}

impl Rules {
    /// The numbers of SPEC §8 follow from the number of connections.
    pub(crate) fn of(limits: &Limits) -> Self {
        let all = limits.authenticated;
        let agents = all.saturating_sub(RESERVED_CONNECTIONS);
        Self {
            all,
            kept: all.checked_div(16).unwrap_or(0).max(1),
            agents,
            agents_keep: agents.min(8),
            principal: 8,
            observer: limits.observer_connections,
            credential: CONNECTIONS_PER_CREDENTIAL,
            rest: Duration::from_secs(1),
        }
    }

    /// Whether `principal`, that has just logged in on `place`, may stay beside `seats`.
    pub(crate) fn admit(
        &self,
        seats: &[Seat],
        principal: PrincipalRef,
        place: &Place,
        swarms: &impl Swarms,
    ) -> Verdict {
        let same = || seats.iter().filter(|s| s.principal == principal);
        let open = seats.len();
        let agents = seats.iter().filter(|s| swarm(&s.place).is_some()).count();
        // For everybody but an operator with few connections.
        let free = (self.all.saturating_sub(self.kept)).saturating_sub(open);
        match principal {
            PrincipalRef::Operator(_) => {
                let has = same().count();
                if has >= self.principal {
                    Verdict::Full("operator connection")
                } else if free > 0 || (has < FEW && open < self.all) {
                    Verdict::Free
                } else {
                    self.instead(seats, agents, place)
                }
            }
            PrincipalRef::Driver(_) => {
                if same().filter(|s| !s.attached).count() >= self.principal {
                    Verdict::Full("driver connection")
                } else if free > 0 {
                    Verdict::Free
                } else {
                    self.instead(seats, agents, place)
                }
            }
            PrincipalRef::Observer(_) => {
                if same().count() >= self.observer {
                    Verdict::Full("observer connection")
                } else if free > 0 {
                    Verdict::Free
                } else {
                    Verdict::Full("authenticated")
                }
            }
            PrincipalRef::Session(_) => {
                if same().count() >= self.credential {
                    return Verdict::Full("session connection");
                }
                let left = free.min(self.agents.saturating_sub(agents));
                if left > self.held_back(seats, agents, place, left, swarms) {
                    return Verdict::Free;
                }
                self.gives_way(seats, place)
                    .map_or(Verdict::Full("session connection"), Verdict::For)
            }
        }
    }

    /// Of the `left` places for agents, those that are not for this one: they wait for the first
    /// agent of a Swarm that has none.
    fn held_back(
        &self,
        seats: &[Seat],
        agents: usize,
        place: &Place,
        left: usize,
        swarms: &impl Swarms,
    ) -> usize {
        // Half of the places that agents have now.
        let most = (left.saturating_add(agents))
            .checked_div(2)
            .unwrap_or(0)
            .min(LONELY);
        if left > most {
            return 0;
        }
        let with: BTreeSet<SwarmId> = seats.iter().filter_map(|s| swarm(&s.place)).collect();
        if swarm(place).is_some_and(|s| !with.contains(&s) && swarms.has_authority(&s)) {
            return 0;
        }
        swarms.others(&with, most)
    }

    /// For an operator or a driver without a free place.
    fn instead(&self, seats: &[Seat], agents: usize, place: &Place) -> Verdict {
        (agents > self.agents_keep)
            .then(|| self.gives_way(seats, place))
            .flatten()
            .map_or(Verdict::Full("authenticated"), Verdict::For)
    }

    /// The connection of an agent that is closed for the one on `place`: one without work, of the
    /// Swarm that has the most, there of the member that has the most, there the one that has
    /// rested longest.
    fn gives_way(&self, seats: &[Seat], place: &Place) -> Option<u64> {
        let counts = Counts::of(seats);
        let new = counts.at(place);
        let more = |has: usize, than: usize| has >= than.saturating_add(2);
        seats
            .iter()
            .filter_map(|s| {
                let of = swarm(&s.place)?;
                let rest = s.rests?;
                let has = counts.at(&s.place);
                let rich = if swarm(place) == Some(of) {
                    more(has.1, new.1)
                } else {
                    more(has.0, new.0)
                };
                (rest.since >= self.rest || (rest.asked && rich)).then_some((
                    has,
                    rest.since,
                    s.place.conn,
                ))
            })
            .max_by_key(|(has, since, conn)| (*has, *since, std::cmp::Reverse(*conn)))
            .map(|(_, _, conn)| conn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_kernel_core::ids::{CredentialId, DriverId, ObserverId, OperatorId};

    const RULES: Rules = Rules {
        all: 64,
        kept: 4,
        agents: 48,
        agents_keep: 8,
        principal: 8,
        observer: 4,
        credential: 4,
        rest: Duration::from_secs(1),
    };
    const NEW: Option<Rest> = Some(Rest {
        since: Duration::ZERO,
        asked: false,
    });

    /// The kernel serves the Swarms 0 to `n`.
    struct Served(u128);
    impl Swarms for Served {
        fn has_authority(&self, swarm: &SwarmId) -> bool {
            (0..self.0).any(|n| SwarmId::from_u128(n) == *swarm)
        }
        fn others(&self, but: &BTreeSet<SwarmId>, most: usize) -> usize {
            (0..self.0)
                .filter(|n| !but.contains(&SwarmId::from_u128(*n)))
                .take(most)
                .count()
        }
    }

    struct House {
        seats: Vec<Seat>,
        last: u64,
        served: Served,
        rules: Rules,
    }

    impl House {
        fn new(served: u128) -> Self {
            Self {
                seats: Vec::new(),
                last: 0,
                served: Served(served),
                rules: RULES,
            }
        }

        fn comes(
            &mut self,
            principal: PrincipalRef,
            payer: Payer,
            member: Option<&str>,
        ) -> Verdict {
            self.last = self.last.saturating_add(1);
            let place = Place {
                payer,
                member: member.map(|m| m.parse().unwrap()),
                conn: self.last,
            };
            let verdict = (self.rules).admit(&self.seats, principal, &place, &self.served);
            match verdict {
                Verdict::Full(_) => return verdict,
                Verdict::For(conn) => {
                    let at = self.seats.iter().position(|s| s.place.conn == conn);
                    let gone = self.seats.remove(at.unwrap());
                    assert!(gone.rests.is_some() && swarm(&gone.place).is_some());
                }
                Verdict::Free => {}
            }
            self.seats.push(Seat {
                principal,
                place,
                attached: false,
                rests: NEW,
            });
            assert!(self.seats.len() <= self.rules.all);
            verdict
        }

        fn agent(&mut self, swarm: u128, member: u128) -> Verdict {
            let credential =
                CredentialId::from_u128(swarm.saturating_mul(1_000).saturating_add(member));
            self.comes(
                PrincipalRef::Session(credential),
                Payer::Swarm(SwarmId::from_u128(swarm)),
                Some(&format!("m{member}")),
            )
        }

        fn operator(&mut self, n: u128) -> Verdict {
            let id = OperatorId::from_u128(n);
            self.comes(PrincipalRef::Operator(id), Payer::Operator(id), None)
        }

        fn driver(&mut self, n: u128) -> Verdict {
            let id = DriverId::from_u128(n);
            self.comes(PrincipalRef::Driver(id), Payer::Driver(id), None)
        }

        fn observer(&mut self, n: u128) -> Verdict {
            let id = ObserverId::from_u128(n);
            self.comes(PrincipalRef::Observer(id), Payer::Observer(id), None)
        }

        fn rest(&mut self, rests: Option<Rest>) {
            for s in &mut self.seats {
                s.rests = rests;
            }
        }

        fn agents(&self) -> usize {
            self.seats
                .iter()
                .filter(|s| swarm(&s.place).is_some())
                .count()
        }
    }

    const FULL: Verdict = Verdict::Full("authenticated");
    const NO_AGENT: Verdict = Verdict::Full("session connection");

    fn rested(ms: u64, asked: bool) -> Option<Rest> {
        Some(Rest {
            since: Duration::from_millis(ms),
            asked,
        })
    }

    #[test]
    fn an_operator_always_gets_in() {
        let mut h = House::new(0);
        for n in 0..60 {
            assert_eq!(h.driver(n), Verdict::Free);
        }
        assert_eq!(h.driver(99), FULL);
        assert_eq!(h.observer(1), FULL);
        assert_eq!(h.agent(1, 1), NO_AGENT);
        for _ in 0..3 {
            assert_eq!(h.operator(1), Verdict::Free);
        }
        assert_eq!(h.operator(1), FULL, "a kept place is not for its fourth");
        assert_eq!(h.operator(2), Verdict::Free);
        assert_eq!(h.operator(3), FULL, "64 are open");
    }

    #[test]
    fn a_principal_has_its_limit_and_an_attached_driver_is_beyond_it() {
        let mut h = House::new(0);
        for _ in 0..8 {
            assert_eq!(h.operator(1), Verdict::Free);
            assert_eq!(h.driver(1), Verdict::Free);
        }
        assert_eq!(h.operator(1), Verdict::Full("operator connection"));
        assert_eq!(h.driver(1), Verdict::Full("driver connection"));
        for s in h
            .seats
            .iter_mut()
            .filter(|s| s.principal == PrincipalRef::Driver(DriverId::from_u128(1)))
        {
            s.attached = true;
        }
        for _ in 0..8 {
            assert_eq!(h.driver(1), Verdict::Free);
        }
        assert_eq!(h.driver(1), Verdict::Full("driver connection"));
        for _ in 0..4 {
            assert_eq!(h.observer(1), Verdict::Free);
        }
        assert_eq!(h.observer(1), Verdict::Full("observer connection"));
    }

    /// 49 members, 48 of them connected and at rest.
    #[test]
    fn one_more_member_than_places_gets_in() {
        let mut h = House::new(1);
        for m in 0..48 {
            assert_eq!(h.agent(0, m), Verdict::Free);
        }
        assert_eq!(h.agent(0, 48), NO_AGENT, "nobody has rested for a second");
        h.rest(rested(999, true));
        assert_eq!(h.agent(0, 48), NO_AGENT, "nobody has two more than it");
        h.rest(rested(1_000, false));
        h.seats[7].rests = rested(5_000, false);
        assert_eq!(
            h.agent(0, 48),
            Verdict::For(8),
            "the one that rested longest"
        );
        h.rest(None);
        assert_eq!(h.agent(0, 49), NO_AGENT, "nobody loses what it works on");
    }

    #[test]
    fn whoever_has_two_more_gives_way_at_once() {
        let mut h = House::new(1);
        for m in 0..12 {
            for _ in 0..4 {
                assert_eq!(h.agent(0, m), Verdict::Free);
            }
            assert_eq!(h.agent(0, m), NO_AGENT, "4 for a credential");
        }
        h.rest(rested(10, false));
        assert_eq!(h.agent(0, 50), NO_AGENT, "none has had a request yet");
        h.rest(rested(10, true));
        assert!(matches!(h.agent(0, 50), Verdict::For(_)));
        h.rest(rested(10, true));
        assert!(matches!(h.agent(0, 50), Verdict::For(_)));
        h.rest(rested(10, true));
        assert!(matches!(h.agent(0, 50), Verdict::For(_)), "4 against 2");
        h.rest(rested(10, true));
        assert_eq!(h.agent(0, 50), NO_AGENT, "4 against 3");
    }

    #[test]
    fn places_wait_for_swarms_that_have_none() {
        let mut h = House::new(4);
        // Three others have no connection: three of the 48 places stay free for them.
        let mut m = 0;
        while h.agent(0, m) == Verdict::Free {
            m += 1;
        }
        assert_eq!(m, 45);
        assert_eq!(h.agent(1, 0), Verdict::Free);
        assert_eq!(h.agent(1, 1), NO_AGENT);
        assert_eq!(
            h.agent(9, 0),
            NO_AGENT,
            "the kernel does not serve that one"
        );
        assert_eq!(h.agent(2, 0), Verdict::Free);
        assert_eq!(h.agent(3, 0), Verdict::Free);
        assert_eq!(h.agents(), 48);
        // Never more than 8, however many there are, and never more than half.
        let mut h = House::new(500);
        let mut m = 0;
        while h.agent(0, m) == Verdict::Free {
            m += 1;
        }
        assert_eq!(m, 40);
        let mut h = House::new(500);
        for n in 0..54 {
            assert_eq!(h.driver(n), Verdict::Free);
        }
        for m in 0..3 {
            assert_eq!(h.agent(0, m), Verdict::Free);
        }
        assert_eq!(h.agent(0, 3), NO_AGENT);
    }

    #[test]
    fn agents_give_way_to_others_down_to_eight() {
        let mut h = House::new(0);
        for m in 0..48 {
            assert_eq!(h.agent(0, m), Verdict::Free);
        }
        h.rest(rested(1_000, false));
        for n in 0..12 {
            assert_eq!(h.driver(n), Verdict::Free);
        }
        for n in 12..52 {
            assert!(matches!(h.driver(n), Verdict::For(_)), "{n}");
        }
        assert_eq!(h.agents(), 8);
        assert_eq!(h.driver(52), FULL);
        for n in 0..4 {
            assert_eq!(h.operator(n), Verdict::Free);
        }
        assert_eq!(h.operator(5), FULL);
    }

    /// Everybody works now and then: each member of many gets in again and again.
    #[test]
    fn everybody_gets_on_with_many_more_than_places() {
        let mut h = House::new(4);
        let mut got = vec![0_u32; 400];
        for round in 0..4_000_u128 {
            let n = round % 400;
            h.rest(rested(1_000, true));
            if !matches!(h.agent(n / 100, n % 100), Verdict::Full(_)) {
                got[usize::try_from(n).unwrap()] += 1;
            }
        }
        assert!(got.iter().all(|n| *n == 10), "{got:?}");
    }

    #[test]
    fn an_operator_and_a_driver_need_three_places() {
        for (all, fits) in [(2, false), (Limits::FEWEST_CONNECTIONS, true)] {
            let mut h = House::new(0);
            h.rules = Rules::of(&Limits {
                authenticated: all,
                ..Limits::default()
            });
            assert_eq!(h.operator(1), Verdict::Free);
            assert_eq!(h.driver(1) == Verdict::Free, fits, "{all}");
        }
    }

    /// Any number of places lets an operator in, unless operators have them all.
    #[test]
    fn other_numbers_keep_the_promise() {
        for all in 1..=80_usize {
            let mut h = House::new(3);
            h.rules = Rules::of(&Limits {
                authenticated: all,
                ..Limits::default()
            });
            for n in 0..200 {
                h.driver(n);
                h.agent(n % 5, n);
                h.observer(n);
            }
            h.rest(None);
            assert!(h.seats.len() < all, "{all}");
            let driver = h
                .seats
                .iter()
                .any(|s| matches!(s.place.payer, Payer::Driver(_)));
            assert_eq!(driver, all > 1);
            assert_eq!(h.operator(1), Verdict::Free, "{all}");
        }
    }
}
