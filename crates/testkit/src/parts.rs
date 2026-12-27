//! One long test as several short ones, so that no single test decides how long a part of the
//! suite takes (`scripts/test-part.sh` spreads tests, not cases).

/// Part `n` of `of` of a list of cases. [`in_parts!`](crate::in_parts) makes them.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    pub n: usize,
    pub of: usize,
}

impl Part {
    /// Every `of`-th case, beginning with number `n`. The parts together are the whole list,
    /// each case once.
    ///
    /// Every part is a test in a process of its own and makes the list anew, so the list must
    /// have the same order each time. Sort what comes from random IDs, and give a query an
    /// `ORDER BY`: otherwise one case runs twice and another one never.
    pub fn take<T>(self, cases: Vec<T>) -> Vec<T> {
        let cases = cases.into_iter().enumerate();
        cases
            .filter(|(i, _)| i.checked_rem(self.of) == Some(self.n))
            .map(|(_, case)| case)
            .collect()
    }
}

/// Makes one test for each name, `run::part_0` and so on, which calls `run` with its [`Part`].
/// The number of parts is the number of the names, and the number of a part is the place of its
/// name. So there is no part without a test, and no case falls between them.
///
/// The names of the tests begin as the name of `run`, so a filter with it finds all of them.
#[macro_export]
macro_rules! in_parts {
    ($run:ident: $($part:ident)+) => {
        mod $run {
            const NAMES: &[&str] = &[$(stringify!($part)),+];
            $(
                #[test]
                fn $part() {
                    let n = NAMES.iter().position(|p| *p == stringify!($part));
                    let n = n.expect("the name is in the list");
                    super::$run($crate::parts::Part { n, of: NAMES.len() });
                }
            )+
        }
    };
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::Part;

    #[test]
    fn the_parts_together_are_the_whole() {
        for of in 1..8 {
            for cases in 0..40_usize {
                let all: Vec<usize> = (0..cases).collect();
                let mut got: Vec<usize> = (0..of)
                    .flat_map(|n| Part { n, of }.take(all.clone()))
                    .collect();
                got.sort_unstable();
                assert_eq!(got, all, "{of} parts");
            }
        }
    }

    /// What the macro made: each test notes its part, and the last one sees them all. They run
    /// at the same time and in any order.
    fn noted(p: Part) {
        static SEEN: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        let mut seen = SEEN.lock().expect("lock");
        assert_eq!(p.of, 3);
        assert!(!seen.contains(&p.n), "{} twice", p.n);
        seen.push(p.n);
        assert!(seen.len() < 3 || (0..3).all(|n| seen.contains(&n)));
    }

    crate::in_parts!(noted: part_0 part_1 part_2);
}
