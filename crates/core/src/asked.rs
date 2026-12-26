//! Who asked for a member (SPEC §12.2 "A leaked token"). A member ID names one member of its
//! Swarm for good (SPEC §14.3), so this is a lasting fact about the ID. It is written with the
//! ID, and nothing that ends or removes the member changes it. A `native` host that moves the
//! member below another one adds to it.

use std::collections::{BTreeMap, BTreeSet};

use crate::ids::{DriverId, MemberId};

/// The drivers that asked for a member **or for any member above it**. Nobody: only an operator
/// brought it. `None`: nobody can say.
pub type AskedBy = Option<BTreeSet<DriverId>>;

/// What is stored with a used member ID.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Used {
    pub asked_by: AskedBy,
    /// An operator started a new agent for the member (`create` in a plan): the admission
    /// order that was reached at the first time. What has a higher one is of the new agent.
    pub restored: Option<u64>,
}

impl Used {
    /// Who asked for the member that has the ID now.
    pub fn now(&self) -> AskedBy {
        if self.restored.is_some() {
            Some(BTreeSet::new())
        } else {
            self.asked_by.clone()
        }
    }
}

/// The list of a member that these ask for below `parent`. What nobody can say of one of them
/// nobody can say of the member.
pub fn below(askers: &AskedBy, parent: Option<&Used>) -> AskedBy {
    let above = parent?.now()?;
    Some(askers.as_ref()?.union(&above).copied().collect())
}

/// The lists that a policy gives its members, by ID: of each whose ID is new, and of each
/// used one whose list grows. Only the policy of a `native` Swarm has members with a parent; it
/// says who that is, and not who asked. A member gets the list of its parent in addition to its
/// own, from the top down, so no list loses a name.
pub fn of_policy(
    members: &BTreeMap<MemberId, Option<MemberId>>,
    used: impl Fn(&MemberId) -> Option<Used>,
) -> BTreeMap<MemberId, AskedBy> {
    // What is known of the members that were looked at, and of parents outside of the policy.
    let mut known: BTreeMap<&MemberId, Option<Used>> = BTreeMap::new();
    let mut lists = BTreeMap::new();
    let mut waiting: Vec<(&MemberId, Option<&MemberId>)> =
        members.iter().map(|(id, p)| (id, p.as_ref())).collect();
    loop {
        let before = waiting.len();
        waiting.retain(|(id, parent)| {
            let had = used(id);
            let own = match &had {
                Some(u) => u.asked_by.clone(),
                None => Some(BTreeSet::new()),
            };
            let asked_by = match parent {
                None => own.clone(),
                Some(p) => {
                    if members.contains_key(p) && !known.contains_key(p) {
                        return true;
                    }
                    let above = known.entry(p).or_insert_with(|| used(p));
                    below(&own, above.as_ref())
                }
            };
            if had.is_none() || asked_by != own {
                lists.insert((*id).clone(), asked_by.clone());
            }
            let restored = had.and_then(|u| u.restored);
            known.insert(id, Some(Used { asked_by, restored }));
            false
        });
        if waiting.len() == before {
            break;
        }
    }
    // Members in a circle and those below one, which no policy has.
    lists.extend(waiting.into_iter().map(|(id, _)| (id.clone(), None)));
    lists
}

/// The stored form: a JSON list of the IDs, sorted, each once.
pub fn to_text(drivers: &BTreeSet<DriverId>) -> String {
    let ids: Vec<String> = drivers.iter().map(|d| format!("\"{d}\"")).collect();
    format!("[{}]", ids.join(","))
}

/// Reads what [`to_text`] wrote, and nothing else.
pub fn from_text(text: &str) -> Option<BTreeSet<DriverId>> {
    let ids = text.strip_prefix('[')?.strip_suffix(']')?;
    let ids = ids.split(',').filter(|_| !ids.is_empty());
    let drivers: Option<BTreeSet<DriverId>> = ids
        .map(|id| id.strip_prefix('"')?.strip_suffix('"')?.parse().ok())
        .collect();
    drivers.filter(|d| to_text(d) == text)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const A: &str = "drv_0123456789ABCDEFGHJKMNPQRS";
    const B: &str = "drv_1123456789ABCDEFGHJKMNPQRS";

    fn set(ids: &[&str]) -> BTreeSet<DriverId> {
        ids.iter().map(|d| d.parse().unwrap()).collect()
    }

    fn used(asked_by: Option<&[&str]>, restored: Option<u64>) -> Used {
        Used {
            asked_by: asked_by.map(set),
            restored,
        }
    }

    #[test]
    fn only_the_stored_form_is_read() {
        for ids in [&[][..], &[A], &[A, B]] {
            assert_eq!(from_text(&to_text(&set(ids))), Some(set(ids)));
        }
        let (a, b) = (format!("\"{A}\""), format!("\"{B}\""));
        for text in [
            String::new(),
            "[".into(),
            "null".into(),
            "[,]".into(),
            "[ ]".into(),
            A.into(),
            format!("[{A}]"),
            format!("[{a},]"),
            format!("[{a},{a}]"),
            format!("[{b},{a}]"),
            format!("[{a}, {b}]"),
            "[\"op_0123456789ABCDEFGHJKMNPQRS\"]".into(),
        ] {
            assert_eq!(from_text(&text), None, "{text}");
        }
    }

    #[test]
    fn a_member_has_the_askers_of_all_above_it() {
        let a = Some(set(&[A]));
        let nobody = Some(set(&[]));
        for (askers, parent, want) in [
            (&a, Some(used(Some(&[]), None)), Some(&[A][..])),
            (&a, Some(used(Some(&[B]), None)), Some(&[A, B])),
            (&a, Some(used(Some(&[B]), Some(0))), Some(&[A])),
            (&a, Some(used(None, Some(7))), Some(&[A])),
            (&nobody, Some(used(Some(&[B]), None)), Some(&[B])),
            (&a, Some(used(None, None)), None),
            (&a, None, None),
            (&None, Some(used(Some(&[]), None)), None),
        ] {
            assert_eq!(below(askers, parent.as_ref()), want.map(set));
        }
    }

    #[test]
    fn a_policy_adds_the_list_of_the_parent() {
        let id = |m: &str| MemberId::parse(m).unwrap();
        let members = [
            // The parent sorts after the child.
            ("a", Some("z")),
            ("z", Some("kid")),
            ("below_unknown", Some("dark")),
            ("back", Some("home")),
            ("kid", Some("lead")),
            ("lead", None),
            ("lost", Some("nobody")),
            ("x", Some("y")),
            ("y", Some("x")),
            // Used before: a list grows, and never loses a name.
            ("late", Some("kid")),
            ("lower", Some("late")),
            ("moved", Some("kid")),
            ("same", Some("kid")),
            ("top", None),
            ("dim", Some("dark")),
            ("fresh", Some("kid")),
            ("below_fresh", Some("fresh")),
        ];
        let members = members.map(|(m, p)| (id(m), p.map(id))).into();
        let stored = |m: &MemberId| match m.as_str() {
            "kid" => Some(used(Some(&[A]), None)),
            "dark" => Some(used(None, None)),
            "home" => Some(used(Some(&[A]), Some(3))),
            "late" | "lower" => Some(used(Some(&[]), None)),
            "moved" => Some(used(Some(&[B]), None)),
            "same" => Some(used(Some(&[A, B]), None)),
            "top" | "dim" => Some(used(Some(&[B]), None)),
            // An operator brought it back. It stays so, and nothing goes on to those below.
            "fresh" => Some(used(Some(&[B]), Some(5))),
            _ => None,
        };
        let want: BTreeMap<MemberId, AskedBy> = [
            ("a", Some(&[A][..])),
            ("z", Some(&[A])),
            ("below_unknown", None),
            ("back", Some(&[])),
            ("lead", Some(&[])),
            ("lost", None),
            ("x", None),
            ("y", None),
            ("late", Some(&[A])),
            ("lower", Some(&[A])),
            ("moved", Some(&[A, B])),
            ("dim", None),
            ("fresh", Some(&[A, B])),
            ("below_fresh", Some(&[])),
        ]
        .map(|(m, list)| (id(m), list.map(set)))
        .into();
        assert_eq!(of_policy(&members, stored), want);
    }
}
