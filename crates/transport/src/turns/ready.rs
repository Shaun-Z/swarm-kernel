//! Indexes of connection heads. A turn reads the first eligible payer, member and connection;
//! changing one head only changes the indexes along that path.

use std::collections::{BTreeMap, BTreeSet};

use super::{Order, Payer, Place};
use swarm_kernel_core::ids::MemberId;

/// Arrival, class, and connection's place in the ordinary order.
type Head = (u64, Order, u64);
type Rank = (u64, u64);
type Member = Option<MemberId>;

#[derive(Debug, Default)]
struct Connections {
    heads: BTreeMap<u64, (Head, bool)>,
    arrival: BTreeSet<(u64, u64)>,
    blocked: BTreeSet<u64>,
    ordinary: BTreeSet<Rank>,
    behind: BTreeSet<Rank>,
    stops: BTreeSet<Rank>,
    key: Option<u64>,
}

impl Connections {
    fn refresh(&mut self, conn: u64, head: Option<Head>, blocked: bool) {
        if blocked {
            self.blocked.insert(conn);
        } else {
            self.blocked.remove(&conn);
        }
        if let Some(((arrival, order, rank), was_blocked)) = self.heads.remove(&conn) {
            self.arrival.remove(&(arrival, conn));
            if !was_blocked {
                self.order(order).remove(&(rank, conn));
            }
        }
        if let Some((arrival, order, rank)) = head {
            self.heads.insert(conn, ((arrival, order, rank), blocked));
            self.arrival.insert((arrival, conn));
            if !blocked {
                self.order(order).insert((rank, conn));
            }
        }
    }

    fn order(&mut self, order: Order) -> &mut BTreeSet<Rank> {
        match order {
            Order::Ordinary => &mut self.ordinary,
            Order::Behind => &mut self.behind,
            Order::Stop => &mut self.stops,
        }
    }

    fn ordinary(&self) -> Option<(u64, u64)> {
        let plain = self.ordinary.first();
        let dependent = self.behind.first().and_then(|rank| {
            let (_, oldest) = self.arrival.first()?;
            let ((_, order, _), blocked) = self.heads.get(oldest)?;
            (!blocked && self.blocked.is_empty() && *order != Order::Stop)
                .then_some((rank, *oldest))
        });
        match (plain, dependent) {
            (Some(plain), Some((rank, oldest))) if rank < plain => Some((rank.0, oldest)),
            (Some((rank, conn)), _) => Some((*rank, *conn)),
            (None, Some((rank, oldest))) => Some((rank.0, oldest)),
            _ => None,
        }
    }

    fn stop(&self) -> Option<(u64, u64)> {
        let (_, conn) = self.stops.first()?;
        let ((arrival, _, _), _) = self.heads.get(conn)?;
        Some((*arrival, *conn))
    }
}

#[derive(Debug, Default)]
struct Members {
    connections: BTreeMap<Member, Connections>,
    ordinary: BTreeSet<(u64, Member)>,
    ordinary_key: Option<u64>,
    stop_key: Option<(u64, u64)>,
}

#[derive(Debug, Default)]
pub(super) struct Ready {
    payers: BTreeMap<Payer, Members>,
    ordinary: BTreeSet<(u64, Payer)>,
    stops: BTreeSet<(u64, u64, Payer)>,
    last_stop: BTreeMap<Payer, u64>,
    stop_turn: u64,
    owed: u64,
}

impl Ready {
    pub(super) fn refresh(
        &mut self,
        place: &Place,
        head: Option<Head>,
        blocked: bool,
        payer_time: u64,
        member_time: u64,
    ) {
        let payer = &place.payer;
        let member = &place.member;
        if head.is_none() && !blocked && !self.payers.contains_key(payer) {
            return;
        }
        let members = self.payers.entry(payer.clone()).or_default();
        let conns = members.connections.entry(member.clone()).or_default();
        conns.refresh(place.conn, head, blocked);
        if let Some(old) = conns.key.take() {
            members.ordinary.remove(&(old, member.clone()));
        }
        if conns.ordinary().is_some() {
            conns.key = Some(member_time);
            members.ordinary.insert((member_time, member.clone()));
        }
        if conns.heads.is_empty() && conns.blocked.is_empty() {
            members.connections.remove(member);
        }
        if let Some(old) = members.ordinary_key.take() {
            self.ordinary.remove(&(old, payer.clone()));
        }
        if !members.ordinary.is_empty() {
            self.ordinary.insert((payer_time, payer.clone()));
            members.ordinary_key = Some(payer_time);
        }
        self.update_stop(payer);
        if self
            .payers
            .get(payer)
            .is_some_and(|m| m.connections.is_empty())
        {
            self.payers.remove(payer);
        }
    }

    fn update_stop(&mut self, payer: &Payer) {
        let Some(members) = self.payers.get_mut(payer) else {
            return;
        };
        if let Some((last, arrival)) = members.stop_key.take() {
            self.stops.remove(&(last, arrival, payer.clone()));
        }
        if let Some((arrival, _)) = members.connections.get(&None).and_then(Connections::stop) {
            let last = self.last_stop.get(payer).copied().unwrap_or(0);
            self.stops.insert((last, arrival, payer.clone()));
            members.stop_key = Some((last, arrival));
        }
    }

    pub(super) fn stop_has_debt_without_ordinary(&self) -> bool {
        self.owed != 0 && self.ordinary.is_empty() && !self.stops.is_empty()
    }

    pub(super) fn next(&self) -> Option<(Place, Option<u64>)> {
        if (self.owed == 0 || self.ordinary.is_empty())
            && let Some((_, _, payer)) = self.stops.first()
        {
            let (_, conn) = self.payers.get(payer)?.connections.get(&None)?.stop()?;
            return Some((
                Place {
                    payer: payer.clone(),
                    member: None,
                    conn,
                },
                None,
            ));
        }
        let (_, payer) = self.ordinary.first()?;
        let members = self.payers.get(payer)?;
        let (_, member) = members.ordinary.first()?;
        let (rank, conn) = members.connections.get(member)?.ordinary()?;
        Some((
            Place {
                payer: payer.clone(),
                member: member.clone(),
                conn,
            },
            Some(rank),
        ))
    }

    pub(super) fn worked(&mut self, payer: &Payer, order: Order, time: u64) {
        let charged = time.max(1);
        if order == Order::Stop {
            self.owed = charged;
            self.stop_turn = self.stop_turn.saturating_add(1);
            self.last_stop.insert(payer.clone(), self.stop_turn);
            self.update_stop(payer);
        } else {
            self.owed = self.owed.saturating_sub(charged);
        }
    }

    pub(super) fn forget(&mut self, payer: &Payer) {
        self.last_stop.remove(payer);
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::turns::Turns;
    use swarm_kernel_core::ids::{DriverId, OperatorId};

    fn op(n: u64, conn: u64) -> Place {
        Place {
            payer: Payer::Operator(OperatorId::from_u128(n.into())),
            member: None,
            conn,
        }
    }

    fn driver(n: u64) -> Place {
        Place {
            payer: Payer::Driver(DriverId::from_u128(n.into())),
            member: None,
            conn: n,
        }
    }

    fn run(t: &mut Turns<u64>, charged: u64) -> (Place, Order, u64) {
        let (p, _, order, request) = t.take_turn().unwrap();
        t.pays(&p, charged);
        t.worked(&p.payer, order, charged);
        (p, order, request)
    }

    #[test]
    fn the_first_stop_follows_only_the_work_already_running() {
        let mut t = Turns::default();
        let a = op(1, 100);
        for n in 1..=60 {
            t.enqueue(&driver(n), Order::Ordinary, n);
        }
        // The earlier 600 ms turn charged to the same operator was ordinary.
        t.pays(&a, 600_000);
        t.enqueue(&a, Order::Stop, 0);
        assert_eq!(run(&mut t, 600_000), (a, Order::Stop, 0));
    }

    #[test]
    fn one_payer_with_a_backlog_gets_only_one_stop_before_the_other() {
        let mut t = Turns::default();
        let a = op(1, 101);
        let b = op(2, 102);
        t.pays(&b, 600_000);
        for id in 0..256 {
            t.enqueue(&a, Order::Stop, id);
        }
        t.enqueue(&b, Order::Stop, 256);
        assert_eq!(run(&mut t, 0).0, a);
        assert_eq!(run(&mut t, 600_000).0, b);
    }

    #[test]
    fn ordinary_work_is_owed_time_not_turns_across_connections() {
        let mut t = Turns::default();
        for conn in 200..208 {
            for n in 0..3 {
                t.enqueue(&op(1, conn), Order::Stop, n);
            }
        }
        let mut ordinary = 0;
        for n in 0..100 {
            t.enqueue(&driver(1), Order::Ordinary, n);
        }
        let mut stops = 0;
        while let Some((place, _, order, _)) = t.take_turn() {
            if order == Order::Stop {
                assert!(
                    ordinary >= stops * 6,
                    "{ordinary} ordinary before stop {stops}"
                );
                stops += 1;
            } else {
                ordinary += 2;
            }
            let amount = if order == Order::Stop { 6 } else { 2 };
            t.pays(&place, amount);
            t.worked(&place.payer, order, amount);
        }
        assert_eq!(stops, 24);
    }

    #[test]
    fn the_latest_stop_sets_the_debt_and_zero_cost_still_counts() {
        let mut t = Turns::default();
        let p = op(1, 100);
        for n in 0..3 {
            t.enqueue(&p, Order::Stop, n);
        }
        assert_eq!(run(&mut t, 600_000).2, 0);
        assert_eq!(run(&mut t, 0).2, 1);
        t.enqueue(&driver(1), Order::Ordinary, 10);
        t.enqueue(&driver(1), Order::Ordinary, 11);
        assert_eq!(run(&mut t, 0).2, 10);
        assert_eq!(run(&mut t, 0).2, 2);
    }

    #[test]
    fn a_blocked_ordinary_head_does_not_owe_a_turn_or_let_its_stop_overtake() {
        let mut t = Turns::default();
        let a = op(1, 100);
        let b = op(2, 101);
        t.enqueue(&a, Order::Ordinary, 1);
        t.enqueue(&a, Order::Stop, 2);
        t.block(&a, true);
        t.enqueue(&b, Order::Stop, 3);
        t.enqueue(&b, Order::Stop, 4);
        t.enqueue(&op(2, 102), Order::Behind, 5);
        assert_eq!(run(&mut t, 600_000).2, 3);
        assert_eq!(run(&mut t, 600_000).2, 4);
        assert_eq!(run(&mut t, 600_000).2, 5);
        assert!(t.take_turn().is_none());
        t.block(&a, false);
        assert_eq!(run(&mut t, 1).2, 1);
        assert_eq!(run(&mut t, 1).2, 2);
    }

    #[test]
    fn a_woken_stop_needs_a_turn_after_a_stop_spent_its_time() {
        let mut t = Turns::default();
        let a = op(1, 100);
        let b = op(2, 101);
        t.enqueue(&a, Order::Stop, 1);
        let (_, arrival, order, id) = t.take_turn().unwrap();
        t.block(&a, true);
        t.pays(&a, 1);
        t.worked(&a.payer, order, 1);
        t.enqueue(&a, Order::Ordinary, 4);
        t.enqueue(&b, Order::Stop, 2);
        // Ordinary work exists but is not ready during the second stop.
        let driver = driver(3);
        t.block(&driver, true);
        t.enqueue(&driver, Order::Ordinary, 3);
        assert_eq!(run(&mut t, 600_000).2, 2);
        t.wake_stop(&a, arrival, id);
        t.block(&driver, false);
        assert_eq!(run(&mut t, 600_000).2, 3);
        assert_eq!(run(&mut t, 600_000).2, 1);
        assert_eq!(run(&mut t, 600_000).2, 4);
    }
    #[test]
    fn a_payer_whose_stops_park_still_spends_its_turn() {
        let a = op(1, 101);
        let a_next = op(1, 102);
        let b = op(2, 103);
        let work = driver(4);
        let mut t = Turns::default();
        t.enqueue(&a, Order::Stop, 1);
        t.enqueue(&a_next, Order::Stop, 2);
        t.enqueue(&b, Order::Stop, 3);
        t.enqueue(&work, Order::Ordinary, 4);

        let (place, arrival, order, id) = t.take_turn().unwrap();
        assert_eq!((place, order, id), (a.clone(), Order::Stop, 1));
        t.block(&a, true);
        t.pays(&a, 600_000);
        t.worked(&a.payer, order, 600_000);
        assert_eq!(run(&mut t, 600_000).2, 4);
        t.wake_stop(&a, arrival, id);
        assert_eq!(run(&mut t, 0).2, 3);
    }

    #[test]
    fn indexed_choices_match_the_paid_time_and_stop_rotation_model() {
        use std::collections::VecDeque;

        for seed in 1..=40_u64 {
            let mut state = seed;
            let mut rand = |n| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state % n
            };
            let places = [op(1, 101), op(2, 102), op(3, 103), driver(4)];
            let mut queues: [VecDeque<u64>; 4] = std::array::from_fn(|_| VecDeque::new());
            let mut last = [0; 3];
            let mut owed = 0_u64;
            let mut turns = Turns::default();
            let (mut request, mut stop_turn) = (0, 0);
            for _ in 0..1000 {
                for _ in 0..rand(4) {
                    let i = rand(4) as usize;
                    request += 1;
                    queues[i].push_back(request);
                    let order = if i == 3 { Order::Ordinary } else { Order::Stop };
                    turns.enqueue(&places[i], order, request);
                }
                let choice = if owed == 0 || queues[3].is_empty() {
                    (0..3)
                        .filter(|&i| !queues[i].is_empty())
                        .min_by_key(|&i| (last[i], queues[i][0]))
                        .or_else(|| (!queues[3].is_empty()).then_some(3))
                } else {
                    Some(3)
                };
                let Some(i) = choice else {
                    assert!(turns.take_turn().is_none());
                    continue;
                };
                let time = rand(27);
                assert_eq!(
                    run(&mut turns, time).2,
                    queues[i].pop_front().unwrap(),
                    "seed {seed}"
                );
                if i == 3 {
                    owed = owed.saturating_sub(time.max(1));
                } else {
                    stop_turn += 1;
                    last[i] = stop_turn;
                    owed = time.max(1);
                }
            }
        }
    }
}
