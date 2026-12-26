//! Independent check of who may write to whom (SPEC §15.6 rule 4, §15.7): every mix of
//! grants, ends of members, ceiling and recipient in a chain of three, against a model
//! that is written from the text and shares nothing with `authz`.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use swarm_kernel_core::authz::{
        Action, Decision, DenyReason, Entry, Liveness, Membership, authorize_with_ceiling,
        ceiling_delegable,
    };
    use swarm_kernel_core::ids::MemberId;
    use swarm_kernel_core::policy::{Grant, MessageScope};

    /// What a member (or a ceiling) names. `None` in an `Option` is "names no grants".
    type Names = Option<Vec<Grant>>;

    fn id(s: &str) -> MemberId {
        MemberId::parse(s).unwrap()
    }

    fn to_only(names: &[&str]) -> Grant {
        Grant::TeamMessage {
            scope: MessageScope::Members(names.iter().map(|n| id(n)).collect()),
        }
    }

    fn to_any() -> Grant {
        Grant::TeamMessage {
            scope: MessageScope::Any,
        }
    }

    /// `lead` is configured, `mid` is its child, `low` the child of `mid`, `sib` a second
    /// child of `lead`. `peer` and `desk` are configured, and `desk` is the only contact.
    struct Team {
        ids: Vec<MemberId>,
        lead: Names,
        mid: Names,
        low: Names,
        ended: BTreeSet<MemberId>,
    }

    const ALL: [&str; 6] = ["lead", "mid", "low", "sib", "peer", "desk"];

    impl Team {
        fn known(&self, name: &str) -> &MemberId {
            self.ids.iter().find(|i| i.as_str() == name).unwrap()
        }

        fn names(&self, name: &str) -> &Names {
            match name {
                "lead" => &self.lead,
                "mid" => &self.mid,
                "low" => &self.low,
                _ => &None,
            }
        }
    }

    impl Membership for Team {
        fn is_contact(&self, id: &MemberId) -> bool {
            id.as_str() == "desk"
        }

        fn entry(&self, id: &MemberId) -> Option<Entry<'_>> {
            let name = ALL.into_iter().find(|n| *n == id.as_str())?;
            let parent = match name {
                "mid" | "sib" => Some(self.known("lead")),
                "low" => Some(self.known("mid")),
                _ => None,
            };
            Some(Entry {
                id: self.known(name),
                parent,
                generated: parent.is_some(),
                grants: self.names(name).as_deref(),
            })
        }
    }

    impl Liveness for Team {
        fn is_live(&self, member: &MemberId) -> bool {
            !self.ended.contains(member)
        }
    }

    /// The members above `who`, itself first.
    fn chain(who: &str) -> &'static [&'static str] {
        match who {
            "lead" => &["lead"],
            "mid" => &["mid", "lead"],
            "low" => &["low", "mid", "lead"],
            other => panic!("{other} does not act here"),
        }
    }

    /// The default rules hold `team.message` to everybody; a list holds what it names.
    fn may_write(names: &Names, to: &str) -> bool {
        names.as_ref().is_none_or(|list| lists(list, to))
    }

    fn lists(list: &[Grant], to: &str) -> bool {
        list.iter().any(|g| match g {
            Grant::TeamMessage { scope } => match scope {
                MessageScope::Any => true,
                MessageScope::Members(m) => m.iter().any(|m| m.as_str() == to),
            },
            _ => false,
        })
    }

    /// The exception: a generated member that itself names a `team.message` grant, to its
    /// direct parent or a contact.
    fn excepted(team: &Team, who: &str, to: &str) -> bool {
        let near = match who {
            "mid" => ["lead", "desk"].contains(&to),
            "low" => ["mid", "desk"].contains(&to),
            _ => false,
        };
        let names = |g: &Grant| matches!(g, Grant::TeamMessage { .. });
        near && team
            .names(who)
            .as_ref()
            .is_some_and(|l| l.iter().any(names))
    }

    fn first_ended(team: &Team, who: &str) -> Option<MemberId> {
        let mut above = chain(who).iter().map(|n| id(n));
        above.find(|m| team.ended.contains(m))
    }

    fn by_the_text(team: &Team, who: &str, to: &str, ceiling: &Names) -> Decision {
        if who == to {
            return Decision::Deny(DenyReason::SelfTarget);
        }
        if !ALL.contains(&to) {
            return Decision::Deny(DenyReason::UnknownTarget);
        }
        if let Some(m) = first_ended(team, who) {
            return Decision::Deny(DenyReason::NotLive(m));
        }
        let general = chain(who).iter().all(|m| may_write(team.names(m), to));
        // A session without a ceiling is bounded by its chain only.
        let below = ceiling.as_ref().is_none_or(|list| lists(list, to));
        if (general || excepted(team, who, to)) && below {
            Decision::Allow
        } else {
            Decision::Deny(DenyReason::NotGranted)
        }
    }

    fn grants() -> Vec<Names> {
        vec![
            None,
            Some(vec![]),
            Some(vec![Grant::SwarmSpawn]),
            Some(vec![to_any()]),
            Some(vec![Grant::SwarmSpawn, to_any()]),
            Some(vec![to_only(&["peer"])]),
            Some(vec![to_only(&["lead", "sib"])]),
            Some(vec![to_only(&["mid"]), to_only(&["desk"])]),
            Some(vec![to_only(&["nobody"])]),
        ]
    }

    fn teams(mut each: impl FnMut(&Team)) {
        let ends: [&[&str]; 6] = [
            &[],
            &["lead"],
            &["mid"],
            &["low"],
            &["mid", "lead"],
            &["sib", "peer", "desk"],
        ];
        for lead in grants() {
            for mid in grants() {
                for low in grants() {
                    for ended in ends {
                        each(&Team {
                            ids: ALL.iter().map(|n| id(n)).collect(),
                            lead: lead.clone(),
                            mid: mid.clone(),
                            low: low.clone(),
                            ended: ended.iter().map(|n| id(n)).collect(),
                        });
                    }
                }
            }
        }
    }

    #[test]
    fn who_may_write_to_whom_is_what_the_text_says() {
        let (mut allowed, mut only_by_the_exception, mut default_to_near) = (0, 0, 0);
        teams(|team| {
            for who in ["lead", "mid", "low"] {
                for to in ALL.into_iter().chain(["nobody"]) {
                    for ceiling in grants() {
                        let (me, target) = (id(who), id(to));
                        let action = Action::MessageSend { to: &target };
                        let got =
                            authorize_with_ceiling(team, team, &me, action, ceiling.as_deref());
                        let want = by_the_text(team, who, to, &ceiling);
                        assert_eq!(
                            got,
                            want,
                            "{who} to {to}, ceiling {ceiling:?}, names {:?}, ended {:?}",
                            chain(who).iter().map(|m| team.names(m)).collect::<Vec<_>>(),
                            team.ended,
                        );
                        if want.is_allowed() {
                            let general =
                                || chain(who).iter().all(|m| may_write(team.names(m), to));
                            let near = to == "desk"
                                || (who, to) == ("mid", "lead")
                                || (who, to) == ("low", "mid");
                            allowed += 1;
                            only_by_the_exception += usize::from(!general());
                            default_to_near +=
                                usize::from(who != "lead" && near && team.names(who).is_none());
                        }
                    }
                }
            }
        });
        // Each part of the rule decided some case alone.
        assert!(allowed > 0 && only_by_the_exception > 0 && default_to_near > 0);
    }

    /// §15.3 check 8: a ceiling may name exactly the members that the session could write
    /// to without it, and an entry without names only what the chain itself delegates.
    #[test]
    fn a_ceiling_names_whom_the_member_reaches_and_no_more() {
        teams(|team| {
            for who in ["lead", "mid", "low"] {
                let me = id(who);
                let fits = |entry: Grant| ceiling_delegable(team, team, &me, &[entry]).is_allowed();
                let live = first_ended(team, who).is_none();
                for to in ALL.into_iter().filter(|to| *to != who) {
                    let reached = by_the_text(team, who, to, &None).is_allowed();
                    assert_eq!(fits(to_only(&[to])), reached, "{who} to {to}");
                    // One name that is out of reach refuses the entry.
                    let peer = by_the_text(team, who, "peer", &None).is_allowed();
                    if who != "peer" {
                        assert_eq!(fits(to_only(&[to, "peer"])), reached && peer);
                    }
                }
                let everybody = |names: &Names| {
                    names.as_ref().is_none_or(|l| {
                        l.iter().any(|g| {
                            matches!(
                                g,
                                Grant::TeamMessage {
                                    scope: MessageScope::Any
                                }
                            )
                        })
                    })
                };
                let whole = live && chain(who).iter().all(|m| everybody(team.names(m)));
                assert_eq!(fits(to_any()), whole, "{who} to everybody");
            }
        });
    }

    /// The exception opens `message.send` only: a member that reaches its parent by it can
    /// neither pass that on to a child nor claim the capability.
    #[test]
    fn the_exception_is_not_a_grant() {
        teams(|team| {
            for (who, parent) in [("mid", "lead"), ("low", "mid")] {
                let me = id(who);
                let live = first_ended(team, who).is_none();
                for to in [parent, "desk"] {
                    let held = chain(who).iter().all(|m| may_write(team.names(m), to));
                    let spawns = chain(who).iter().all(|m| {
                        let list = team.names(m).as_ref();
                        list.is_some_and(|l| l.contains(&Grant::SwarmSpawn))
                    });
                    let request = [to_only(&[to])];
                    let spawn = Action::MemberSpawn { grants: &request };
                    let got = authorize_with_ceiling(team, team, &me, spawn, None);
                    assert_eq!(got.is_allowed(), live && spawns && held, "{who} for {to}");
                    let claim = Action::Capability {
                        kind: "team.message",
                        scope: Some(to),
                    };
                    let got = authorize_with_ceiling(team, team, &me, claim, None);
                    assert_eq!(got.is_allowed(), live && held, "{who} claims {to}");
                }
            }
        });
    }
}
