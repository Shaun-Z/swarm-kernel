//! Who may still put a request into the queue (SPEC §8). It is decided when the request arrives,
//! before anything of it is read, and the answer to one that finds no place is `busy`.
//!
//! Each open connection has a few places of its own. All others are shared, and one payer gets only
//! a part of them. What a closed connection left counts as shared too: otherwise a client that
//! logs in, sends and closes again and again would fill the queue for everybody.

use std::collections::{BTreeMap, VecDeque};

use swarm_kernel_core::ids::{MemberId, SessionId, SwarmId};

use crate::turns::{Payer, Place};

/// How many requests may wait or be parked.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rules {
    /// Of one open connection, whatever others do.
    pub own: usize,
    /// Of all together beyond that.
    pub shared: usize,
    /// Of `shared`, for one payer.
    pub payer: usize,
    /// Bytes of the requests of one connection.
    pub bytes: usize,
    /// On one connection of a driver, for one member, for one Swarm and for all members. The rest
    /// is left for the work of the driver itself.
    pub member: usize,
    pub swarm: usize,
    pub members: usize,
    /// Of all observers together. They have no part in the others.
    pub observers: usize,
}

/// For whom a driver passes on a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Acts {
    pub swarm: SwarmId,
    pub session: SessionId,
}

/// What a request needs until it has run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub bytes: usize,
    pub acts: Option<Acts>,
}

#[derive(Debug)]
struct Conn {
    payer: Payer,
    member: Option<MemberId>,
    /// In the order in which they came. They end in this order too: nothing overtakes on a
    /// connection, also not what is parked.
    asks: VecDeque<Ask>,
    /// The client is gone, and its requests still wait.
    left: bool,
}

#[derive(Debug)]
pub(crate) struct Places {
    rules: Rules,
    conns: BTreeMap<u64, Conn>,
    /// The shared places that each payer has now, and all together.
    payers: BTreeMap<Payer, usize>,
    shared: usize,
}

impl Conn {
    fn observes(&self) -> bool {
        matches!(self.payer, Payer::Observer(_))
    }

    /// How many of its requests count as shared.
    fn shared(&self, own: usize) -> usize {
        if self.observes() {
            0
        } else if self.left {
            self.asks.len()
        } else {
            self.asks.len().saturating_sub(own)
        }
    }
}

impl Places {
    pub(crate) fn new(rules: Rules) -> Self {
        Self {
            rules,
            conns: BTreeMap::new(),
            payers: BTreeMap::new(),
            shared: 0,
        }
    }

    /// `conn` has logged in.
    pub(crate) fn open(&mut self, place: Place) {
        self.conns.entry(place.conn).or_insert(Conn {
            payer: place.payer,
            member: place.member,
            asks: VecDeque::new(),
            left: false,
        });
    }

    /// Changes `conn`, and what it has of the shared places with it.
    fn change<T>(&mut self, conn: u64, change: impl FnOnce(&mut Conn) -> T) -> Option<T> {
        let c = self.conns.get_mut(&conn)?;
        let before = c.shared(self.rules.own);
        let out = change(c);
        let after = c.shared(self.rules.own);
        let payer = self.payers.entry(c.payer.clone()).or_default();
        *payer = payer.saturating_sub(before).saturating_add(after);
        self.shared = self.shared.saturating_sub(before).saturating_add(after);
        if *payer == 0 {
            self.payers.remove(&c.payer);
        }
        if c.left && c.asks.is_empty() {
            self.conns.remove(&conn);
        }
        Some(out)
    }

    /// Whether the request gets a place on `conn`. It has it then.
    pub(crate) fn take(&mut self, conn: u64, ask: Ask) -> bool {
        self.has_room(conn, &ask) && self.change(conn, |c| c.asks.push_back(ask)).is_some()
    }

    fn has_room(&self, conn: u64, ask: &Ask) -> bool {
        let Some(c) = self.conns.get(&conn).filter(|c| !c.left) else {
            return false;
        };
        let bytes = c
            .asks
            .iter()
            .map(|a| a.bytes)
            .fold(ask.bytes, usize::saturating_add);
        if !c.asks.is_empty() && bytes > self.rules.bytes {
            return false;
        }
        if c.observes() {
            let all = (self.conns.values()).filter(|o| o.observes());
            return all.map(|o| o.asks.len()).sum::<usize>() < self.rules.observers;
        }
        let closed = || {
            (self.conns.values()).filter(|o| o.left && o.payer == c.payer && o.member == c.member)
        };
        let has = self.payers.get(&c.payer).copied().unwrap_or(0);
        let shared = has < self.rules.payer && self.shared < self.rules.shared;
        // A principal or Swarm member with requests left on a closed connection must use
        // shared places on every open connection until those requests run.
        if !shared && (c.asks.len() >= self.rules.own || closed().next().is_some()) {
            return false;
        }
        let Some(acts) = ask.acts.filter(|_| matches!(c.payer, Payer::Driver(_))) else {
            return true;
        };
        let (mut member, mut swarm, mut members) = (0_usize, 0_usize, 0_usize);
        for a in (closed().chain([c]))
            .flat_map(|c| &c.asks)
            .filter_map(|a| a.acts)
        {
            members = members.saturating_add(1);
            swarm = swarm.saturating_add(usize::from(a.swarm == acts.swarm));
            member = member.saturating_add(usize::from(a == acts));
        }
        member < self.rules.member && swarm < self.rules.swarm && members < self.rules.members
    }

    /// The first request of `conn` that had a place has run.
    pub(crate) fn give(&mut self, conn: u64) {
        self.change(conn, |c| c.asks.pop_front());
    }

    /// How many requests have a place.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.conns.values().map(|c| c.asks.len()).sum()
    }

    /// The client is gone. What it left keeps its places until it has run.
    pub(crate) fn close(&mut self, conn: u64) {
        self.change(conn, |c| c.left = true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_kernel_core::ids::{DriverId, ObserverId, OperatorId};

    const RULES: Rules = Rules {
        own: 8,
        shared: 512,
        payer: 128,
        bytes: 1_000,
        member: 8,
        swarm: 32,
        members: 48,
        observers: 256,
    };
    const PLAIN: Ask = Ask {
        bytes: 1,
        acts: None,
    };

    fn payer(n: u128) -> Payer {
        Payer::Operator(OperatorId::from_u128(n))
    }

    fn open_principal(p: &mut Places, conn: u64, payer: Payer) {
        p.open(Place {
            conn,
            payer,
            member: None,
        });
    }

    fn agent(p: &mut Places, conn: u64, swarm: u128, member: &str) {
        p.open(Place {
            conn,
            payer: Payer::Swarm(SwarmId::from_u128(swarm)),
            member: Some(member.parse().unwrap()),
        });
    }

    /// So many of `n` requests get a place.
    fn takes(p: &mut Places, conn: u64, n: usize, ask: Ask) -> usize {
        (0..n).filter(|_| p.take(conn, ask)).count()
    }

    fn acts(swarm: u128, session: u128) -> Ask {
        Ask {
            bytes: 1,
            acts: Some(Acts {
                swarm: SwarmId::from_u128(swarm),
                session: SessionId::from_u128(session),
            }),
        }
    }

    #[test]
    fn each_connection_has_its_own_places_whatever_others_do() {
        let mut p = Places::new(RULES);
        for conn in 0..10 {
            open_principal(&mut p, conn, payer(conn.into()));
        }
        // 128 of the shared ones for each, until all 512 are gone.
        for conn in 0..9 {
            let more = if conn < 4 { 128 } else { 0 };
            assert_eq!(takes(&mut p, conn, 200, PLAIN), 8 + more, "{conn}");
        }
        open_principal(&mut p, 10, payer(0));
        assert_eq!(
            takes(&mut p, 10, 200, PLAIN),
            8,
            "the payer has another one"
        );
        // A place that is given back is free again, for whoever comes first.
        p.give(0);
        assert_eq!(takes(&mut p, 9, 200, PLAIN), 9);
    }

    /// SPEC §8: the client that logs in, sends, closes and logs in again.
    #[test]
    fn whoever_comes_and_goes_gets_no_more() {
        let mut p = Places::new(RULES);
        open_principal(&mut p, 0, payer(0));
        let mut got = 0;
        for conn in 1..1_000 {
            open_principal(&mut p, conn, payer(1));
            got += takes(&mut p, conn, 64, PLAIN);
            p.close(conn);
        }
        assert!(got <= RULES.payer + RULES.own, "{got}");
        assert_eq!(takes(&mut p, 0, 64, PLAIN), 64, "somebody else has room");
        // As soon as its old requests have run, it has room again.
        let left: Vec<(u64, usize)> = p.conns.iter().map(|(c, k)| (*c, k.asks.len())).collect();
        for (conn, n) in left {
            for _ in 0..n {
                p.give(conn);
            }
        }
        open_principal(&mut p, 1_000, payer(1));
        assert_eq!(takes(&mut p, 1_000, 200, PLAIN), 136);
    }

    /// Lead: a member that comes and goes, beside another member of its Swarm.
    #[test]
    fn lead_a_member_that_comes_and_goes_takes_nothing_from_its_peers() {
        let mut p = Places::new(RULES);
        agent(&mut p, 0, 1, "peer");
        for conn in 1..100 {
            agent(&mut p, conn, 1, "reconnects");
            takes(&mut p, conn, 64, PLAIN);
            p.close(conn);
        }
        assert_eq!(
            takes(&mut p, 0, 8, PLAIN),
            8,
            "an open connection of a peer"
        );
        agent(&mut p, 1_000, 1, "peer");
        assert_eq!(
            takes(&mut p, 1_000, 8, PLAIN),
            8,
            "a new connection of a peer"
        );
        agent(&mut p, 1_001, 1, "reconnects");
        assert_eq!(
            takes(&mut p, 1_001, 8, PLAIN),
            0,
            "another connection of the same member"
        );
    }

    #[test]
    fn a_driver_keeps_room_for_its_own_work() {
        let mut p = Places::new(RULES);
        let driver = || Payer::Driver(DriverId::from_u128(1));
        open_principal(&mut p, 1, driver());
        assert_eq!(takes(&mut p, 1, 20, acts(1, 1)), 8);
        for session in 2..10 {
            takes(&mut p, 1, 20, acts(1, session));
        }
        assert_eq!(p.conns[&1].asks.len(), 32);
        assert_eq!(takes(&mut p, 1, 20, acts(2, 20)), 8);
        assert_eq!(takes(&mut p, 1, 20, acts(3, 30)), 8);
        assert_eq!(takes(&mut p, 1, 20, acts(4, 40)), 0, "48 for all members");
        assert_eq!(takes(&mut p, 1, 16, PLAIN), 16);
        // What the old connection left counts on the next one.
        p.close(1);
        open_principal(&mut p, 2, driver());
        assert_eq!(takes(&mut p, 2, 20, acts(4, 40)), 0);
        assert_eq!(takes(&mut p, 2, 20, PLAIN), 20);
        p.give(1);
        assert_eq!(takes(&mut p, 2, 20, acts(4, 40)), 1);
        // Only a driver passes on what others want.
        open_principal(&mut p, 3, payer(3));
        assert_eq!(takes(&mut p, 3, 20, acts(1, 1)), 20);
    }

    #[test]
    fn long_requests_fill_a_connection_sooner() {
        let mut p = Places::new(RULES);
        open_principal(&mut p, 1, payer(1));
        let long = Ask {
            bytes: 400,
            acts: None,
        };
        assert_eq!(takes(&mut p, 1, 5, long), 2);
        assert_eq!(takes(&mut p, 1, 5, PLAIN), 5);
        assert!(!p.take(1, long));
        p.give(1);
        assert!(p.take(1, long));
        // One alone always has room: a frame has its own limit.
        open_principal(&mut p, 2, payer(2));
        let longest = Ask {
            bytes: 5_000,
            acts: None,
        };
        assert_eq!(takes(&mut p, 2, 2, longest), 1);
    }

    /// Observers take no place from anybody, and what a closed one left counts among them.
    #[test]
    fn observers_have_their_own_part() {
        let mut p = Places::new(RULES);
        for conn in 0..8 {
            open_principal(&mut p, conn, Payer::Observer(ObserverId::from_u128(1)));
            assert_eq!(
                takes(&mut p, conn, 64, PLAIN),
                if conn < 4 { 64 } else { 0 }
            );
            p.close(conn);
        }
        open_principal(&mut p, 9, payer(1));
        assert_eq!(takes(&mut p, 9, 200, PLAIN), 136);
        p.give(0);
        open_principal(&mut p, 10, Payer::Observer(ObserverId::from_u128(2)));
        assert_eq!(takes(&mut p, 10, 64, PLAIN), 1);
    }

    /// Random histories: the sums are right, an open connection of somebody who left nothing
    /// behind always has its own places, and nobody has much more than the part of one payer.
    #[test]
    fn the_places_add_up() {
        for seed in 0..200_u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut next = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let mut p = Places::new(RULES);
            let (mut open, mut waiting, mut last) = (Vec::new(), Vec::new(), 0);
            for _ in 0..3_000 {
                match next(20) {
                    0 | 1 if open.len() < 64 => {
                        last += 1;
                        let who = next(6);
                        if who < 3 {
                            agent(
                                &mut p,
                                last,
                                who.into(),
                                ["alice", "bob", "carol"][next(3) as usize],
                            );
                        } else {
                            open_principal(&mut p, last, payer(who.into()));
                        }
                        open.push(last);
                    }
                    2 if !open.is_empty() => {
                        let at = usize::try_from(next(open.len() as u64)).unwrap();
                        p.close(open.swap_remove(at));
                    }
                    3..=5 if !waiting.is_empty() => {
                        let at = usize::try_from(next(waiting.len() as u64)).unwrap();
                        p.give(waiting.swap_remove(at));
                    }
                    _ if !open.is_empty() => {
                        let conn = open[usize::try_from(next(open.len() as u64)).unwrap()];
                        let c = &p.conns[&conn];
                        let left = p
                            .conns
                            .values()
                            .any(|o| o.left && o.payer == c.payer && o.member == c.member);
                        let safe = c.asks.len() < RULES.own && !left;
                        let took = p.take(conn, PLAIN);
                        assert!(took || !safe, "seed {seed}");
                        if took {
                            waiting.push(conn);
                        }
                    }
                    _ => {}
                }
                let sum: usize = p.conns.values().map(|c| c.shared(RULES.own)).sum();
                assert_eq!(sum, p.shared);
                assert_eq!(p.payers.values().sum::<usize>(), p.shared);
                assert_eq!(
                    p.conns.values().map(|c| c.asks.len()).sum::<usize>(),
                    waiting.len()
                );
                for n in p.payers.values() {
                    assert!(*n <= RULES.payer + 64 * RULES.own, "seed {seed}: {n}");
                }
                assert!(p.shared <= RULES.shared + 64 * RULES.own + 12 * RULES.own);
            }
            for conn in waiting {
                p.give(conn);
            }
            for conn in open {
                p.close(conn);
            }
            assert!(p.conns.is_empty() && p.payers.is_empty() && p.shared == 0);
        }
    }
}
