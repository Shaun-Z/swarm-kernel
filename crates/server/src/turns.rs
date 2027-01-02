//! Which Swarms a timer pass looks at one by one. Those with work are in every pass, and those
//! where something was written that can have ended a member are in the next one. The others take
//! turns, so that damage in a Swarm that nobody uses is noticed too, and an idle Swarm costs
//! almost nothing.

use std::collections::BTreeSet;

use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::traits::{MonoMs, Written};

/// Every Swarm has its turn within this time (SPEC §15.11 allows about twice as much).
pub(crate) const ROUND_MS: u64 = 5_000;
/// So many Swarms have their turn in any case. A kernel with no more of them looks at each in
/// every pass.
pub(crate) const AT_LEAST: usize = 4;

/// Volatile: the first pass after a start takes every Swarm.
#[derive(Clone, Debug)]
pub(crate) struct Turns {
    /// Where something was written, until a pass has succeeded there.
    written: Written,
    /// The place in the round: the last Swarm that had its turn, and when the last pass was.
    last: Option<SwarmId>,
    at: Option<MonoMs>,
}

impl Default for Turns {
    fn default() -> Self {
        Self {
            written: Written::Anywhere,
            last: None,
            at: None,
        }
    }
}

impl Turns {
    pub(crate) fn note(&mut self, written: Written) {
        self.written.add(written);
    }

    /// There are only these Swarms.
    pub(crate) fn only(&mut self, all: &BTreeSet<SwarmId>) {
        match &mut self.written {
            Written::Swarms(these) => these.retain(|s| all.contains(s)),
            Written::Anywhere => self.written = Written::Swarms(all.clone()),
        }
    }

    /// A pass looked at the Swarms of `turn`. Those of `failed` are in the next one again.
    pub(crate) fn done(&mut self, turn: &BTreeSet<SwarmId>, failed: BTreeSet<SwarmId>) {
        if let Written::Swarms(these) = &mut self.written {
            these.retain(|s| !turn.contains(s));
        }
        self.written.add(Written::Swarms(failed));
    }

    /// The Swarms of `sound` for a pass at `now`.
    pub(crate) fn take(
        &mut self,
        sound: &BTreeSet<SwarmId>,
        with_work: &BTreeSet<SwarmId>,
        now: MonoMs,
    ) -> BTreeSet<SwarmId> {
        let written = |s: &SwarmId| match &self.written {
            Written::Swarms(these) => these.contains(s),
            Written::Anywhere => true,
        };
        let (mut turn, idle): (BTreeSet<SwarmId>, Vec<SwarmId>) =
            (sound.iter()).fold(Default::default(), |(mut turn, mut idle), s| {
                if with_work.contains(s) || written(s) {
                    turn.insert(*s);
                } else {
                    idle.push(*s);
                }
                (turn, idle)
            });
        let passed = self.at.map_or(ROUND_MS, |at| now.0.saturating_sub(at.0));
        self.at = Some(now);
        // By the time that passed, and rounded up: slow passes make a round no longer.
        let share = u64::try_from(idle.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(passed.min(ROUND_MS))
            .div_ceil(ROUND_MS);
        let many = usize::try_from(share).unwrap_or(usize::MAX).max(AT_LEAST);
        let after = self.last.map_or(0, |id| idle.partition_point(|s| *s <= id));
        let (before, behind) = idle.split_at(after);
        for s in behind.iter().chain(before).take(many) {
            turn.insert(*s);
            self.last = Some(*s);
        }
        turn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: std::ops::Range<u128>) -> BTreeSet<SwarmId> {
        n.map(SwarmId::from_u128).collect()
    }

    /// Past the first pass.
    fn begun(all: &BTreeSet<SwarmId>) -> Turns {
        let mut t = Turns::default();
        t.only(all);
        assert_eq!(t.take(all, &BTreeSet::new(), MonoMs(0)), *all);
        t.done(all, BTreeSet::new());
        t
    }

    /// Passes `every` ms until each of `all` had its turn.
    fn round(t: &mut Turns, all: &BTreeSet<SwarmId>, from: u64, every: u64) -> u64 {
        let mut left = all.clone();
        let mut now = from;
        while !left.is_empty() {
            now = now.saturating_add(every);
            assert!(now.saturating_sub(from) <= 1_000_000, "it never ends");
            for s in t.take(all, &BTreeSet::new(), MonoMs(now)) {
                left.remove(&s);
            }
        }
        now.saturating_sub(from)
    }

    #[test]
    fn a_round_takes_no_longer_however_many_and_however_slow() {
        for n in [1, 4, 5, 12, 100, 1_000, 5_000] {
            let all = ids(0..n);
            for every in [1, 100, 333, 1_000, 4_999, 5_000, 60_000] {
                let mut t = begun(&all);
                for _ in 0..3 {
                    let took = round(&mut t, &all, 0, every);
                    assert!(took <= ROUND_MS.max(every) + every, "{n} {every} {took}");
                    t.at = Some(MonoMs(0));
                }
            }
        }
    }

    #[test]
    fn a_pass_takes_its_share_and_no_more() {
        let all = ids(0..1_000);
        let mut t = begun(&all);
        assert_eq!(t.take(&all, &BTreeSet::new(), MonoMs(100)).len(), 20);
        assert_eq!(t.take(&all, &BTreeSet::new(), MonoMs(101)).len(), AT_LEAST);
        // The clock stands still, and goes back.
        assert_eq!(t.take(&all, &BTreeSet::new(), MonoMs(101)).len(), AT_LEAST);
        assert_eq!(t.take(&all, &BTreeSet::new(), MonoMs(50)).len(), AT_LEAST);
        assert_eq!(t.take(&all, &BTreeSet::new(), MonoMs(9_000)), all);
    }

    #[test]
    fn those_with_work_do_not_use_up_the_turns_of_the_others() {
        let all = ids(0..12);
        let work = ids(0..6);
        let mut t = begun(&all);
        let mut seen = BTreeSet::new();
        for _ in 0..2 {
            let turn = t.take(&all, &work, MonoMs(0));
            assert!(turn.is_superset(&work));
            assert_eq!(turn.len(), work.len() + AT_LEAST);
            seen.extend(turn);
        }
        assert_eq!(seen, all);
        // One with work that is gone meanwhile is nobody's turn.
        let some = ids(3..12);
        assert!(t.take(&some, &work, MonoMs(0)).is_subset(&some));
    }

    /// The last one, the next one and one behind it leave, and others come.
    #[test]
    fn whoever_comes_and_goes_moves_nobody_elses_turn() {
        let mut all = ids(10..30);
        let mut t = begun(&all);
        let none = BTreeSet::new();
        assert_eq!(t.take(&all, &none, MonoMs(0)), ids(10..14));
        for gone in [13, 14, 20] {
            all.remove(&SwarmId::from_u128(gone));
        }
        all.extend(ids(0..3));
        assert_eq!(t.take(&all, &none, MonoMs(0)), ids(15..19));
        assert_eq!(t.take(&all, &none, MonoMs(0)), {
            let mut turn = ids(19..24);
            turn.remove(&SwarmId::from_u128(20));
            turn
        });
        assert_eq!(t.take(&all, &none, MonoMs(0)), ids(24..28));
        let mut turn = ids(28..30);
        turn.extend(ids(0..2));
        assert_eq!(t.take(&all, &none, MonoMs(0)), turn);
        assert_eq!(t.take(&BTreeSet::new(), &none, MonoMs(0)), none);
        assert_eq!(t.take(&all, &none, MonoMs(0)).len(), AT_LEAST);
    }

    #[test]
    fn what_was_written_waits_for_a_pass_that_succeeds() {
        let all = ids(0..100);
        let one = ids(90..91);
        let none = BTreeSet::new();
        let mut t = begun(&all);
        t.note(Written::Swarms(one.clone()));
        for _ in 0..3 {
            t.only(&all);
            let turn = t.take(&all, &none, MonoMs(0));
            assert!(turn.is_superset(&one));
            t.done(&turn, one.clone());
        }
        let turn = t.take(&all, &none, MonoMs(0));
        t.done(&turn, BTreeSet::new());
        assert!(!t.take(&all, &none, MonoMs(0)).is_superset(&one));
        // One that is not served at the moment stays noted, and one that is gone does not.
        t.note(Written::Swarms(ids(99..101)));
        t.only(&all);
        let turn = t.take(&ids(0..99), &none, MonoMs(0));
        t.done(&turn, BTreeSet::new());
        assert_eq!(t.written, Written::Swarms(ids(99..100)));
        t.note(Written::Anywhere);
        t.note(Written::Swarms(one));
        assert_eq!(t.take(&all, &none, MonoMs(0)), all);
    }
}
