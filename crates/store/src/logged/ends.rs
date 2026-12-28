//! For tests: whether the log says of every row that a call ended or replaced what the
//! comparison of a start needs to know it by (SPEC §15.11). The harness asks after each call of
//! each test, so a new way in which a row ends is found by the first test that goes it.

use super::*;

/// The rows that gave something at one moment, and where the log was.
#[allow(missing_debug_implementations)]
pub struct Giving {
    mark: i64,
    rows: Rows,
    ext: ext::Rows,
    /// The session, the member and the issuer of each live credential of a `kernel` Swarm.
    credentials: BTreeMap<String, [String; 3]>,
    /// The Swarm and the name of each generated member that ended.
    over: BTreeSet<(String, String)>,
    /// The state and the lease of each open delivery.
    deliveries: BTreeMap<String, (String, u64)>,
}

/// What a call did to the rows that gave something.
#[derive(Debug, Default)]
pub struct Ends {
    /// The table, and the kind of the event that a start would know the end by.
    pub named: BTreeSet<(&'static str, String)>,
    pub silent: Vec<Silent>,
}

/// A row that ended, while the log has nothing that a start would know it by.
#[derive(Debug)]
pub struct Silent {
    pub table: &'static str,
    /// The state that it had, if it is a delivery.
    pub from: String,
    pub row: String,
    /// The events of the call; for a delivery only those that name it.
    pub events: BTreeSet<String>,
}

impl SqliteStore {
    /// `None` when the ledger has damage: then a row can end without a word that names it.
    pub fn giving(&self) -> Option<Giving> {
        self.read_giving().ok()
    }

    fn read_giving(&self) -> Result<Giving, OpenError> {
        let swarms = self.swarms_that_read()?;
        let mut rows = self.rows_to_compare(&swarms)?;
        for i in rows.intents.values_mut() {
            i.leased = i.lease_epoch;
        }
        for p in rows.principals.values_mut() {
            p.rotated = p.epoch.saturating_sub(1);
        }
        let mut credentials = BTreeMap::new();
        self.each(
            "SELECT credential_id, session_id, member, issued_by FROM credentials
             WHERE state = 'live' AND swarm_id IN
                (SELECT swarm_id FROM swarm_authority WHERE authority = 'kernel')",
            |r| {
                if let (Some(id), Some(session), Some(member), Some(by)) =
                    (text(r, 0), text(r, 1), text(r, 2), text(r, 3))
                {
                    credentials.insert(id, [session, member, by]);
                }
                Ok(())
            },
        )?;
        let mut over = BTreeSet::new();
        self.each(
            "SELECT swarm_id, member_id FROM lineage GROUP BY swarm_id, member_id
             HAVING min(state = 'terminated') = 1",
            |r| {
                if let (Some(swarm), Some(member)) = (text(r, 0), text(r, 1)) {
                    over.insert((swarm, member));
                }
                Ok(())
            },
        )?;
        let mut deliveries = BTreeMap::new();
        let open = format!(
            "SELECT delivery_id, state, lease_epoch FROM deliveries WHERE state NOT IN ({})",
            terminal_states()
        );
        self.each(&open, |r| {
            if let (Some(id), Some(state), Some(lease)) = (text(r, 0), text(r, 1), number(r, 2)) {
                deliveries.insert(id, (state, lease));
            }
            Ok(())
        })?;
        Ok(Giving {
            mark: self.audit_mark().map_err(|_| OpenError::Unavailable)?,
            ext: ext::Rows::load(self, &swarms)?,
            rows,
            credentials,
            over,
            deliveries,
        })
    }

    /// What gave something in `before` and gives less now. An event that cannot be read says
    /// nothing here.
    pub fn ends_since(&self, mut before: Giving) -> Ends {
        let mut out = Ends::default();
        let Ok(now) = self.read_giving() else {
            return out;
        };
        if now.mark < before.mark {
            return out;
        }
        let mut kinds = BTreeSet::new();
        let mut own: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut said: BTreeMap<String, Against> = BTreeMap::new();
        let read = self.swarms_that_read().and_then(|swarms| {
            let sql = format!(
                "SELECT id, at, swarm, kind, detail, actor, delivery_id FROM audit
                 WHERE id > {} ORDER BY id",
                before.mark
            );
            self.each(&sql, |r| {
                let (Some(kind), Some(detail)) = (text(r, 3), text(r, 4)) else {
                    return Ok(());
                };
                let e = Event {
                    id: r.get(0).map_err(|e| open_err(&e))?,
                    at: number(r, 1),
                    swarm: swarms.registered_at(r, 2),
                    kind: &kind,
                    detail: &detail,
                };
                if ext::KINDS.contains(&e.kind) {
                    before.ext.take(&e).ok();
                } else if KINDS.contains(&e.kind) {
                    before.rows.take(&e, text(r, 5).as_deref()).ok();
                }
                if let Some(id) = text(r, 6) {
                    own.entry(id).or_default().insert(kind.clone());
                }
                if let Some(id) = text(r, 6)
                    && let Some((state, lease)) = before.deliveries.get(&id)
                {
                    let against = said.entry(id).or_default();
                    match after(&e) {
                        Ok(After::Leased(epoch)) if epoch > *lease => note_against(against, &e),
                        Ok(After::One(can)) if !can.iter().any(|s| s.as_str() == state) => {
                            note_against(against, &e);
                        }
                        Ok(After::Same) | Err(Unreadable) => {}
                        // As in a start: a later event says where the delivery is.
                        Ok(_)
                            if against
                                .as_ref()
                                .is_some_and(|(_, k)| k == "delivery.leased") => {}
                        Ok(_) => *against = None,
                    }
                }
                kinds.insert(kind);
                Ok(())
            })
        });
        if read.is_err() {
            return out;
        }
        let mut end = |table: &'static str, what: &str, against: Option<&str>| {
            if let Some(kind) = against {
                out.named.insert((table, kind.to_owned()));
            } else {
                let delivery = before
                    .deliveries
                    .get(what)
                    .filter(|_| table == "deliveries");
                out.silent.push(Silent {
                    table,
                    from: delivery.map(|(state, _)| state.clone()).unwrap_or_default(),
                    row: what.to_owned(),
                    events: match delivery {
                        Some(_) => own.get(what).cloned().unwrap_or_default(),
                        None => kinds.clone(),
                    },
                });
            }
        };
        fn kind(against: &Against) -> Option<&str> {
            against.as_ref().map(|(_, kind)| kind.as_str())
        }
        let (was, is) = (&before.rows, &now.rows);
        for (id, p) in was.principals.iter().filter(|(_, p)| p.live) {
            let now = is.principals.get(id);
            if !now.is_some_and(|n| n.live && n.epoch == p.epoch) {
                let counts = p.revoked || p.rotated >= p.epoch;
                end("principals", id, kind(&p.against).filter(|_| counts));
            }
        }
        for (key @ (_, who), (epoch, against)) in &was.grants {
            let now = is.grants.get(key).map(|(n, _)| *n);
            // A grant goes with its principal, and alone it gives nothing.
            let revoked = now.is_none() && is.principals.get(who).is_none_or(|p| !p.live);
            if *epoch > 0 && now != Some(*epoch) && !revoked {
                end("grants", who, kind(against));
            }
        }
        for (id, against) in &was.credentials {
            // One of a session that is over or of somebody else, of an issuer that was revoked, or
            // of a Swarm that is not under the kernel gives nothing. A switch to the kernel ends
            // the sessions that are left, and a start ends those of a generated member that ended.
            let ended = |s: &Session| {
                let member = (s.swarm.to_string(), s.member.clone());
                now.over.contains(&member)
            };
            let gives = before
                .credentials
                .get(id)
                .is_some_and(|[session, member, by]| {
                    is.sessions
                        .get(session)
                        .is_some_and(|s| s.member == *member && !ended(s))
                        && is.principals.get(by).is_some_and(|p| p.live)
                });
            if !is.credentials.contains_key(id) && (gives || against.is_some()) {
                end("credentials", id, kind(against));
            }
        }
        for (swarm, p) in &was.policies {
            let now = is.policies.get(swarm);
            if now.is_none_or(|n| (n.revision, &n.digest) != (p.revision, &p.digest)) {
                let named = was.committed.get(swarm).map(|_| "policy.committed");
                end("policies", &swarm.to_string(), named);
            }
        }
        for (id, s) in &was.sessions {
            let now = is.sessions.get(id);
            if now.is_none() {
                let key = (s.swarm, s.member.clone());
                let next = was.bound.get(&key).and_then(|(_, a)| kind(a));
                end("sessions", id, kind(&s.ended).or(next));
            }
            if now.is_some_and(|n| n.suspended) && !s.suspended {
                end("sessions", id, kind(&s.suspension));
            }
        }
        for (key @ (_, member, generation), against) in &was.lineage {
            if !is.lineage.contains_key(key) {
                end("lineage", &format!("{member} {generation}"), kind(against));
            }
        }
        for (id, (_, against)) in &was.proposals {
            if !is.proposals.contains_key(id) {
                end("proposals", id, kind(against));
            }
        }
        for (id, i) in &was.intents {
            if is.intents.get(id).map(|n| n.lease_epoch) != Some(i.lease_epoch) {
                end("intents", id, kind(&i.against));
            }
        }
        for (id, p) in &was.passphrases {
            if is.passphrases.get(id).map(|n| n.changed_at) != Some(p.changed_at) {
                let set = p.set.as_ref().map(|(.., kind)| kind.as_str());
                end("operator_passphrase", id, set.or(kind(&p.gone)));
            }
        }
        for (id, row) in &before.deliveries {
            let now = now.deliveries.get(id);
            if now != Some(row) {
                end("deliveries", id, said.get(id).and_then(kind));
            }
        }
        before.ext.ends(&now.ext, &mut end);
        out
    }
}
