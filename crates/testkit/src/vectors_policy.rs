//! Case-based protocol 0.4 policy vectors (SPEC §15.6, §15.7; H1-1) that ask the
//! core authorization rules directly: the ceiling intersection, the `contact_members`
//! topology exception, delegation through one link, and per-case step fixtures.
//! Their policies go through the wire decoder ([`PolicyWire::to_core`]), so a
//! policy the kernel would refuse fails the vector instead of being checked.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use swarm_kernel_core::authz::{
    Action, Decision, Liveness, authorize_with_ceiling, ceiling_delegable,
};
use swarm_kernel_core::ids::{MemberId, PoolId};
use swarm_kernel_core::lineage::{Effective, LineageEntry, LineageState, SpawnPolicy, SpawnReason};
use swarm_kernel_core::policy::{Grant, Policy};
use swarm_kernel_proto::wire::{GrantWire, PolicyWire, grant_to_core};

use crate::backend::FixtureStore;
use crate::vectors::{R, Vector, only};

/// Runs the adapter for `v`, or `None` if there is none (reported as deferred).
pub(crate) fn run<S: FixtureStore>(v: &Vector) -> Option<R> {
    let f: fn(&Vector) -> R = match v.id.as_str() {
        "policy-v04-ceiling-intersection" | "policy-v04-contact-members-topology" => {
            authorize_cases
        }
        // `split-scope` (R3, #104 note): delegation from the union of same-name
        // grants at one link, in the same case shape.
        "policy-v04-omitted-delegates-implied" | "policy-v04-split-scope" => delegation_cases,
        "policy-v04-pool-allowlist-omitted" => step_cases::<S>,
        "policy-v04-pool-allowlist-omitted-core" => spawn_pool_cases,
        _ => return None,
    };
    // The cases say what they expect.
    Some(only("expected", &v.expected, &["all_cases_match"]).and_then(|()| f(v)))
}

/// Members with a bound session; `None` means every member.
struct Live(Option<BTreeSet<MemberId>>);

impl Liveness for Live {
    fn is_live(&self, member: &MemberId) -> bool {
        self.0.as_ref().is_none_or(|dead| !dead.contains(member))
    }
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
    v.get(key).ok_or_else(|| format!("missing `{key}`"))
}

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    field(v, key)?
        .as_str()
        .ok_or_else(|| format!("`{key}` is not a string"))
}

fn member(id: &str) -> Result<MemberId, String> {
    MemberId::parse(id).map_err(|e| format!("member id {id:?}: {e}"))
}

fn policy(value: &Value) -> Result<Policy, String> {
    let wire: PolicyWire =
        serde_json::from_value(value.clone()).map_err(|e| format!("policy: {e}"))?;
    wire.to_core().map_err(|e| format!("policy: {e}"))
}

/// `null` or absent: the default rules (`None`); otherwise each grant decoded as a
/// policy grant is.
fn grants(value: Option<&Value>) -> Result<Option<Vec<Grant>>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(list) => {
            let wire: Vec<GrantWire> =
                serde_json::from_value(list.clone()).map_err(|e| format!("grants: {e}"))?;
            wire.iter()
                .map(|g| grant_to_core(g).map_err(|e| format!("grant: {e}")))
                .collect::<Result<Vec<_>, _>>()
                .map(Some)
        }
    }
}

/// A Role `id` with `grants`; `null` or absent omits them (the default rules).
fn role(id: &str, grants: Option<&Value>) -> Value {
    let mut role = Map::new();
    role.insert("role_id".into(), json!(id));
    if let Some(g) = grants.filter(|g| !g.is_null()) {
        role.insert("grants".into(), g.clone());
    }
    Value::Object(role)
}

fn expect(name: &str, what: &str, got: bool, want: bool) -> R {
    if got == want {
        Ok(())
    } else {
        Err(format!("{name}: {what} {got}, want {want}"))
    }
}

/// Cases `{member, member_origin, parent_member_id?, member_grants, ancestor_active?,
/// ceiling?, capability, scope?, expected_allowed}` over the fixture's policy. A
/// configured member gets `member_grants` through a Role of its own; a generated one
/// is a lineage member under `parent_member_id`. `team.message` with a scope is the
/// `message.send` decision (as `capability.check` asks it); anything else
/// is the generic presence rule.
fn authorize_cases(v: &Vector) -> R {
    let base = field(field(&v.input, "fixture")?, "policy")?;
    let cases = field(&v.input, "cases")?
        .as_array()
        .ok_or("`cases` is not an array")?;
    if cases.is_empty() {
        return Err("no cases".into());
    }
    for case in cases {
        let name = text(case, "name")?;
        let id = member(text(case, "member")?)?;
        let own = grants(case.get("member_grants")).map_err(|e| format!("{name}: {e}"))?;
        let mut value = base.clone();
        let generated = match text(case, "member_origin")? {
            "configured" => {
                let role = role("case_member_role", case.get("member_grants"));
                let roles = value
                    .get_mut("roles")
                    .and_then(Value::as_array_mut)
                    .ok_or("fixture policy has no `roles`")?;
                roles.push(role);
                let members = value
                    .get_mut("members")
                    .and_then(Value::as_array_mut)
                    .ok_or("fixture policy has no `members`")?;
                let entry = members
                    .iter_mut()
                    .find(|m| m.get("member_id").and_then(Value::as_str) == Some(id.as_str()))
                    .ok_or_else(|| format!("{name}: {id} is not a configured member"))?;
                entry["role_id"] = json!("case_member_role");
                None
            }
            "generated" => Some(member(text(case, "parent_member_id")?)?),
            other => return Err(format!("{name}: unknown member_origin {other:?}")),
        };
        let policy = policy(&value).map_err(|e| format!("{name}: {e}"))?;
        let mut lineage = BTreeMap::new();
        if let Some(parent) = &generated {
            lineage.insert(
                id.clone(),
                LineageEntry {
                    parent: parent.clone(),
                    grants: own,
                    state: LineageState::Active,
                    depth: 1,
                    generation: 1,
                },
            );
        }
        let effective = Effective::new(&policy, lineage);
        let dead = match (case.get("ancestor_active"), &generated) {
            (Some(Value::Bool(false)), Some(parent)) => Some(BTreeSet::from([parent.clone()])),
            (Some(Value::Bool(false)), None) => {
                return Err(format!("{name}: ancestor_active without a parent"));
            }
            _ => None,
        };
        let live = Live(dead);
        let ceiling = match case.get("ceiling") {
            None => None,
            Some(c) => Some(
                grants(Some(c))
                    .map_err(|e| format!("{name}: ceiling {e}"))?
                    .unwrap_or_default(),
            ),
        };
        let capability = text(case, "capability")?;
        let scope = case.get("scope").and_then(Value::as_str);
        let to;
        let action = match (capability, scope) {
            ("team.message", Some(target)) => {
                to = member(target)?;
                Action::MessageSend { to: &to }
            }
            (kind, scope) => Action::Capability { kind, scope },
        };
        let decision = authorize_with_ceiling(&effective, &live, &id, action, ceiling.as_deref());
        let want = field(case, "expected_allowed")?
            .as_bool()
            .ok_or("`expected_allowed` is not a boolean")?;
        expect(name, "allowed", decision.is_allowed(), want)?;
    }
    Ok(())
}

/// Cases `{link_grants, requested_grants, expected_delegable}`: whether the requested
/// grants are delegable through one configured link whose Role has `link_grants`
/// (`null`: omitted). This is the issue-time ceiling check, which is the delegation
/// rule over the link's chain (SPEC §15.6, §15.7).
fn delegation_cases(v: &Vector) -> R {
    let cases = field(&v.input, "cases")?
        .as_array()
        .ok_or("`cases` is not an array")?;
    if cases.is_empty() {
        return Err("no cases".into());
    }
    let link = member("link")?;
    for case in cases {
        let name = text(case, "name")?;
        let role = role("link_role", case.get("link_grants"));
        let policy = policy(&json!({
            "format": 2,
            "roles": [role],
            "members": [{"member_id": "link", "role_id": "link_role"}],
            "concurrency": {"pools": {}, "expiry_minutes": 30}
        }))
        .map_err(|e| format!("{name}: {e}"))?;
        let requested = grants(Some(field(case, "requested_grants")?))
            .map_err(|e| format!("{name}: requested {e}"))?
            .unwrap_or_default();
        let effective = Effective::new(&policy, BTreeMap::new());
        let decision = ceiling_delegable(&effective, &Live(None), &link, &requested);
        let want = field(case, "expected_delegable")?
            .as_bool()
            .ok_or("`expected_delegable` is not a boolean")?;
        expect(name, "delegable", matches!(decision, Decision::Allow), want)?;
    }
    Ok(())
}

/// Cases `{name, fixture, steps, expected}`: each case is one step vector, run with
/// the step runner like the other 0.4 policy step vectors.
fn step_cases<S: FixtureStore>(v: &Vector) -> R {
    let cases = field(&v.input, "cases")?
        .as_array()
        .ok_or("`cases` is not an array")?;
    if cases.is_empty() {
        return Err("no cases".into());
    }
    for case in cases {
        let name = text(case, "name")?;
        let one = Vector {
            path: v.path.clone(),
            id: format!("{}#{name}", v.id),
            applies_to: v.applies_to.clone(),
            area: v.area.clone(),
            input: json!({"fixture": field(case, "fixture")?, "steps": field(case, "steps")?}),
            expected: field(case, "expected")?.clone(),
        };
        crate::vectors_authority::run::<S>(&one).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(())
}

/// Cases `{allowed_pools, child_pool (null: omitted), expected_allowed,
/// expected_reason?}` over [`SpawnPolicy::reasons`] with spawning on and nothing
/// else outside the policy (SPEC §15.6, R2 item 8). `expected_reason` names the core
/// reason: `pool` is [`SpawnReason::Pool`], on the wire `pool` too.
fn spawn_pool_cases(v: &Vector) -> R {
    let cases = field(&v.input, "cases")?
        .as_array()
        .ok_or("`cases` is not an array")?;
    if cases.is_empty() {
        return Err("no cases".into());
    }
    let pool = |t: &str| PoolId::parse(t).map_err(|e| format!("pool {t:?}: {e}"));
    for case in cases {
        let name = text(case, "name")?;
        let allowed_pools = field(case, "allowed_pools")?
            .as_array()
            .ok_or("`allowed_pools` is not an array")?
            .iter()
            .map(|p| {
                p.as_str()
                    .ok_or("pool is not a string".to_owned())
                    .and_then(pool)
            })
            .collect::<Result<_, _>>()?;
        let child = match field(case, "child_pool")? {
            Value::Null => None,
            Value::String(t) => Some(pool(t)?),
            _ => return Err(format!("{name}: `child_pool` is not a string or null")),
        };
        let policy = SpawnPolicy {
            auto_approve: true,
            allowed_pools,
            ..SpawnPolicy::default()
        };
        let reasons = policy.reasons(child.as_ref(), 1, 0, 0);
        let want = field(case, "expected_allowed")?
            .as_bool()
            .ok_or("`expected_allowed` is not a boolean")?;
        expect(name, "allowed", reasons.is_empty(), want)?;
        if let Some(reason) = case.get("expected_reason") {
            let want = match reason.as_str() {
                Some("pool") => vec![SpawnReason::Pool],
                other => return Err(format!("{name}: unknown expected_reason {other:?}")),
            };
            if reasons != want {
                return Err(format!("{name}: reasons {reasons:?}, want {want:?}"));
            }
        }
    }
    Ok(())
}
