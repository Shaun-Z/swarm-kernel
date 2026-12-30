//! What `operator approve` shows before it reads the passphrase (SPEC §12.4 "Summary").
//!
//! Every gated operation has a summary of its own. It takes the parameters apart field by
//! field and without `..`, so a new field does not compile until somebody decides how a human
//! sees it. What the request only points to comes from the ledger. When something cannot be
//! shown there is nothing to approve, and the error says why.
//!
//! Nothing that somebody else chose can look like a line of the summary: values are
//! JSON-encoded, [`shown`] escapes what acts on a terminal, and [`fitted`] breaks long lines
//! itself and marks where they go on.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};
use swarm_kernel_core::authority::{AuthorityRecord, PlacementRecord, SwarmOrigin};
use swarm_kernel_core::binding::intent_may_have_run;
use swarm_kernel_core::credential::TTL_DEFAULT_MS;
use swarm_kernel_core::delivery::DeliveryState;
use swarm_kernel_core::error::{KernelError, Reason};
use swarm_kernel_core::ext_paseo::READ_METHODS;
use swarm_kernel_core::ext_paseo::shadow::{WindowRecord, WindowState};
use swarm_kernel_core::ext_paseo::switch::ConfirmedDifference;
use swarm_kernel_core::ids::{MemberId, OperatorId, PoolId, SwarmId, WindowId};
use swarm_kernel_core::lineage::{
    Intent, IntentKind, IntentState, LaunchDigests, Proposal, ProposalState, SpawnPolicy,
};
use swarm_kernel_core::operator::GrantKind;
use swarm_kernel_core::policy::{Grant, IMPLIED_BY_OMITTED, Member, Policy};
use swarm_kernel_core::traits::{AuthorityStore, ControlStore, SessionRecord, SessionsOf};
use swarm_kernel_proto::credential::{
    OpenCredential, SessionCredentialIssueParams, SessionOpenParams,
};
use swarm_kernel_proto::envelope::{self, Params};
use swarm_kernel_proto::ext_paseo::ExtParams;
use swarm_kernel_proto::ext_paseo::plan::{
    PlacementChangeParams, PublicationWire, RebindEntryWire, WorkspaceWire,
};
use swarm_kernel_proto::ext_paseo::register::SwarmRegisterParams;
use swarm_kernel_proto::ext_paseo::shadow::{
    ShadowWindowCloseParams, ShadowWindowDiscardParams, ShadowWindowOpenParams, Trust, WindowScope,
};
use swarm_kernel_proto::ext_paseo::switch::{
    BarrierWire, HostWire, PlacementWire, RegistrationWire, SwarmModeBeginParams,
};
use swarm_kernel_proto::lifecycle::{
    self, IntentResolveParams, MemberApproveParams, PlanAction, PlanEntryWire,
};
use swarm_kernel_proto::text::{Digest, Uint53};
use swarm_kernel_proto::wire::{
    self, CreateRegistrationWire, DeliveryResolveParams, GrantWire, PolicyCommitParams, SessionRef,
    SwarmCreateParams, grant_to_core,
};
use swarm_kernel_server::approval::{Adopted, Facts, RightsBefore};
use swarm_kernel_server::{Imported, OpenNow, Openable, Service, Store};

use crate::operator::Request;

type Lines = Vec<String>;

// ------------------------------------------------------------------ text

/// The narrowest terminal on which a summary is shown.
pub const MIN_COLUMNS: usize = 40;
/// For a terminal that does not say how wide it is.
const DEFAULT_COLUMNS: usize = 80;
/// Where a line goes on in the next row. [`shown`] escapes it, so no value can contain it.
const GOES_ON: &str = "\u{21b3} ";

/// How many columns `c` takes at most, or `None` for a character that is shown escaped: one
/// that acts on the terminal, takes no column, joins or reorders others, or is not known here.
/// Terminals disagree about many characters outside ASCII, so each of those counts as two.
fn columns(c: char) -> Option<usize> {
    match c {
        ' '..='~' => Some(1),
        // Latin, Greek and Cyrillic letters without the combining marks.
        '\u{a1}'..='\u{ac}'
        | '\u{ae}'..='\u{24f}'
        | '\u{386}'..='\u{3ff}'
        | '\u{400}'..='\u{482}'
        | '\u{48a}'..='\u{52f}'
        | '\u{1e00}'..='\u{1eff}'
        // Dashes, quotation marks and dots.
        | '\u{2010}'..='\u{2027}'
        // Chinese, Japanese and Korean.
        | '\u{3001}'..='\u{3029}'
        | '\u{3041}'..='\u{3096}'
        | '\u{309b}'..='\u{30ff}'
        | '\u{3105}'..='\u{312f}'
        | '\u{3400}'..='\u{4dbf}'
        | '\u{4e00}'..='\u{9fff}'
        | '\u{ac00}'..='\u{d7a3}'
        | '\u{ff01}'..='\u{ff60}' => Some(2),
        _ => None,
    }
}

/// Lines as one text. JSON encoding leaves characters that act on a terminal instead of
/// showing; everything that [`columns`] does not know is escaped here, so what a human
/// approves is what is stored.
pub(crate) fn shown(lines: &[String]) -> String {
    let lines = lines.iter().map(|line| {
        line.chars()
            .map(|c| match columns(c) {
                Some(_) => c.to_string(),
                None => c.escape_unicode().to_string(),
            })
            .collect::<String>()
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// JSON on one line in which every character that [`columns`] does not know is escaped. All of
/// them stand in texts, so it stays the same JSON.
pub fn escaped(value: &Value) -> String {
    let mut out = String::new();
    for c in value.to_string().chars() {
        if columns(c).is_some() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// `path` as a message shows it: what a request file names may hold any character.
pub fn shown_path(path: &std::path::Path) -> String {
    shown(&[path.display().to_string()])
}

/// A message for stderr. It may have several lines; nothing else in it acts on the
/// terminal.
pub fn message(text: &str) -> String {
    let lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    shown(&lines)
}

/// `text` of [`shown`] for a terminal of `width` columns: a line that is longer goes on in
/// rows that begin with a mark, so no part of a value begins a row unmarked.
pub fn fitted(text: &str, width: Option<u16>) -> Result<String, String> {
    let width = width.map_or(DEFAULT_COLUMNS, usize::from);
    if width < MIN_COLUMNS {
        return Err(format!(
            "the terminal has {width} columns; the request is shown only on one with at least \
             {MIN_COLUMNS}"
        ));
    }
    // Some terminals go to the next row as soon as the last column is taken.
    let width = width.saturating_sub(1);
    let mut out = String::with_capacity(text.len());
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let mut used = 0_usize;
        for c in line.chars() {
            let takes = columns(c).unwrap_or(2);
            if used.saturating_add(takes) > width {
                out.push('\n');
                out.push_str(GOES_ON);
                used = 3;
            }
            out.push(c);
            used = used.saturating_add(takes);
        }
    }
    Ok(out)
}

/// A value: JSON-encoded, so no control character and no quotation mark ends it, and with
/// every space after the first of a run escaped.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::new();
    let mut after_space = false;
    for c in json!(text).to_string().chars() {
        if c == ' ' && after_space {
            out.push_str("\\u0020");
        } else {
            out.push(c);
        }
        after_space = c == ' ';
    }
    out
}

fn list(items: impl IntoIterator<Item = String>) -> String {
    let items: Vec<String> = items.into_iter().collect();
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items.join(", ")
    }
}

/// `  label:          value`, with the values of all lines in one column.
fn field(label: &str, value: impl std::fmt::Display) -> String {
    format!("  {:<15} {value}", format!("{label}:"))
}

fn or_none(value: Option<String>) -> String {
    value.unwrap_or_else(|| "(none)".to_owned())
}

fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unreadable<E>(_: E) -> String {
    "the ledger cannot be read, so the request cannot be shown".to_owned()
}

// ------------------------------------------------------------------ the request

/// What a human is about to approve: the text, and the ledger facts in it that the grant is
/// bound to (SPEC §12.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approval {
    /// Its lines, not yet [`fitted`] to a terminal.
    pub text: String,
    /// `None` for a read grant, which changes nothing.
    pub facts_digest: Option<[u8; 32]>,
}

/// Reads what `r` is about. An error means that there is nothing to approve. On a ledger that
/// a running kernel writes, the caller makes it one read ([`SqliteStore::at_one_commit`]), so
/// that the facts of the grant are the ones in the text.
///
/// [`SqliteStore::at_one_commit`]: swarm_kernel_store::SqliteStore::at_one_commit
pub fn approval<S: Store>(service: &Service<S>, r: &Request) -> Result<Approval, String> {
    let params = envelope::parse_params(r.method, r.params.clone())
        .map_err(|e| format!("request file: params: {e}"))?;
    let facts = service
        .approval_facts(&params)
        .map_err(unreadable)?
        .ok_or_else(|| missing(&params))?;
    let digest = facts
        .digest(r.method)
        .map_err(|_| "the request cannot be shown")?;
    let body = body(service, r, params, &facts)?;
    let mut lines = vec![
        "Approve this kernel request?".to_owned(),
        field("operator", r.operator),
        field("kind", r.kind.as_str()),
        field("method", r.method.as_str()),
    ];
    lines.push(field(
        "request digest",
        format!("sha256:{}", hex(&r.digest)),
    ));
    if r.kind == GrantKind::Operation {
        let op = r.params.get("operation_id").and_then(Value::as_str);
        lines.push(field("operation_id", op.map_or("-".to_owned(), quoted)));
    }
    lines.extend(body.lines);
    lines.extend(body.last);
    lines.push(String::new());
    Ok(Approval {
        text: shown(&lines),
        facts_digest: (r.kind == GrantKind::Operation).then_some(digest),
    })
}

/// The text of [`approval`].
pub fn summary_of<S: Store>(service: &Service<S>, r: &Request) -> Result<String, String> {
    Ok(approval(service, r)?.text)
}

fn missing(params: &Params) -> String {
    let what = match params {
        Params::IntentResolve(_) => "an intent",
        // The Swarm of a delivery is checked with it.
        Params::DeliveryResolve(_) => "a delivery",
        _ => "a Swarm",
    };
    format!("the request names {what} that this kernel does not have")
}

/// The lines between the head and the digest, and the ones right above the prompt.
#[derive(Default)]
struct Body {
    lines: Lines,
    last: Lines,
}

impl From<Lines> for Body {
    fn from(lines: Lines) -> Self {
        Self {
            lines,
            last: Vec::new(),
        }
    }
}

fn body<S: Store>(
    service: &Service<S>,
    r: &Request,
    params: Params,
    facts: &Facts,
) -> Result<Body, String> {
    if r.kind == GrantKind::Read {
        let swarm = r.swarm()?.map(|s| s.to_string());
        return Ok(vec![
            field(
                "covers",
                format!("{} (15 minutes at most)", READ_METHODS.join(", ")),
            ),
            field("swarm_id", or_none(swarm)),
        ]
        .into());
    }
    let store = service.store();
    Ok(match params {
        Params::SwarmCreate(p) => create_lines(*p)?.into(),
        Params::Extension(ExtParams::SwarmRegister(p)) => register_lines(store, p)?.into(),
        Params::Extension(ExtParams::PlacementChange(p)) => placement_lines(store, *p)?.into(),
        Params::Extension(ExtParams::ShadowWindowOpen(p)) => window_open_lines(store, p)?.into(),
        Params::Extension(ExtParams::ShadowWindowClose(p)) => window_close_lines(store, p)?.into(),
        Params::Extension(ExtParams::ShadowWindowDiscard(p)) => {
            window_discard_lines(store, p)?.into()
        }
        Params::Extension(ExtParams::SwarmModeBegin(p)) => {
            begin_lines(service, &r.operator, *p)?.into()
        }
        Params::PolicyCommit(p) => return commit_lines(service, *p, facts),
        Params::MemberApprove(p) => approve_lines(service, p)?.into(),
        Params::IntentResolve(p) => intent_lines(service, p)?.into(),
        Params::DeliveryResolve(p) => delivery_lines(service, p)?.into(),
        Params::SessionOpen(p) => open_lines(service, *p)?.into(),
        Params::SessionCredentialIssue(p) => issue_lines(store, *p)?.into(),
        _ => {
            return Err(format!(
                "{} has no summary, so it cannot be approved",
                r.method.as_str()
            ));
        }
    })
}

// ------------------------------------------------------------------ shared parts

fn authority_of<S: AuthorityStore>(store: &S, swarm: &SwarmId) -> Result<AuthorityRecord, String> {
    store
        .authority(swarm)
        .map_err(unreadable)?
        .ok_or_else(|| "the request names a Swarm that this kernel does not have".to_owned())
}

/// The Swarm by ID and, when the ledger has one, its title.
fn swarm_line(swarm: &AuthorityRecord) -> String {
    let title = match &swarm.origin {
        SwarmOrigin::Created(c) => c.title.clone(),
        SwarmOrigin::Registered => swarm
            .ext
            .registration
            .as_ref()
            .map(|r| r.team_title.clone()),
    };
    field(
        "swarm",
        format!(
            "{} title {}",
            swarm.swarm,
            title.map_or("(none recorded)".to_owned(), |t| quoted(&t))
        ),
    )
}

fn session_text(s: &SessionRecord) -> String {
    format!("{} epoch {} owner {}", s.session_id, s.epoch.get(), s.owner)
}

fn session_ref(SessionRef { session_id, epoch }: &SessionRef) -> String {
    format!("{} epoch {}", session_id.0, epoch.get())
}

fn placement_text(
    PlacementWire {
        project_ref,
        workspace_ref,
    }: &PlacementWire,
) -> String {
    refs_text(project_ref.as_str(), workspace_ref.as_str())
}

fn refs_text(project: &str, workspace: &str) -> String {
    format!(
        "project_ref {} workspace_ref {}",
        quoted(project),
        quoted(workspace)
    )
}

fn launch_text(l: &LaunchDigests) -> String {
    format!(
        "launch_digest sha256:{} prompt_digest sha256:{}",
        hex(&l.launch),
        hex(&l.prompt)
    )
}

/// One effective grant with its scope.
fn grant_text(g: &Grant) -> String {
    match g.scope_values() {
        None => format!("{} unscoped", quoted(g.kind())),
        Some(scope) => {
            let scope: Vec<String> = scope.iter().map(|s| quoted(s)).collect();
            format!("{} scope [{}]", quoted(g.kind()), scope.join(","))
        }
    }
}

/// Grants in the words of a policy. `None` stands for omitted ones, which select the default
/// rules.
fn grants_text(grants: Option<&[Grant]>) -> String {
    match grants {
        None => format!(
            "default rules: {} (unscoped)",
            IMPLIED_BY_OMITTED.join(", ")
        ),
        Some([]) => "none".to_owned(),
        Some(g) => g.iter().map(grant_text).collect::<Vec<_>>().join("; "),
    }
}

/// What the credential may do and for how long. The time is what is approved: it runs
/// from the issue, not from the approval.
fn credential_lines(
    ceiling: Option<&[GrantWire]>,
    ttl_ms: Option<Uint53>,
) -> Result<Lines, String> {
    let mut lines = match ceiling {
        None => vec![field("ceiling", "follows the member's grants")],
        Some([]) => vec![field("ceiling", "receive only")],
        Some(entries) => {
            let mut shown = vec!["  ceiling:".to_owned()];
            for g in entries {
                let g = grant_to_core(g).map_err(|_| "a ceiling entry is not a valid grant")?;
                shown.push(format!("    {}", grant_text(&g)));
            }
            shown
        }
    };
    let (ttl, from) = match ttl_ms {
        Some(ms) => (ms.get(), "given"),
        None => (TTL_DEFAULT_MS, "absent: default"),
    };
    let minutes = ttl / 60_000;
    lines.push(format!(
        "  ttl_ms ({from}): {ttl} (about {} h {} min, from the issue on)",
        minutes / 60,
        minutes % 60
    ));
    Ok(lines)
}

const ACTS: &str = "  Whoever holds the credential acts as this member.";

/// One plan entry, whatever the rules of its action say: the call checks them.
fn plan_line(e: &PlanEntryWire) -> String {
    let PlanEntryWire {
        action,
        member_id,
        expected_session,
        launch_digest,
        prompt_digest,
        binding_kind,
        replay_key,
    } = e;
    let action = match action {
        PlanAction::Create => "create",
        PlanAction::Reset => "reset",
        PlanAction::Archive => "archive",
    };
    let mut text = format!("    {action} {}", quoted(member_id.0.as_str()));
    if let Some(s) = expected_session {
        text += &format!(" session {}", session_ref(s));
    }
    if let Some(k) = binding_kind {
        text += &format!(" binding_kind {}", quoted(k.0.as_str()));
    } else if action != "archive" {
        text += " binding_kind (absent: the call refuses it)";
    }
    for (name, digest) in [
        ("launch_digest", launch_digest),
        ("prompt_digest", prompt_digest),
    ] {
        if let Some(d) = digest {
            text += &format!(" {name} {}", d.as_str());
        }
    }
    text += &format!(" replay_key {}", quoted(replay_key.0.as_str()));
    text
}

// ------------------------------------------------------------------ policies

/// What a policy says about one member, with the rights of its Role.
struct Seat<'a> {
    member: &'a Member,
    caps: &'a BTreeMap<PoolId, u32>,
    grants: Option<&'a [Grant]>,
}

impl<'a> Seat<'a> {
    fn of(policy: &'a Policy, member: &'a Member) -> Self {
        let grants = match policy.role(&member.role) {
            Some(role) => role.grants.as_deref(),
            // A policy with a missing Role is not valid; no rights all the same.
            None => Some(&[][..]),
        };
        Self {
            member,
            caps: &policy.concurrency().pools,
            grants,
        }
    }

    fn name(&self) -> String {
        quoted(self.member.id.as_str())
    }

    fn role(&self) -> String {
        quoted(self.member.role.as_str())
    }

    fn pool(&self) -> String {
        pool_text(self.member.pool.as_ref(), self.caps)
    }

    /// Only the policy of a `native` Swarm names generated members.
    fn origin(&self) -> String {
        match self.member.parent() {
            None => "configured".to_owned(),
            Some(p) => format!("generated by {}", quoted(p.as_str())),
        }
    }

    fn rights(&self) -> String {
        grants_text(self.grants)
    }

    /// The rights as a set, to tell a change of them from another way to write them.
    fn holds(&self) -> BTreeSet<String> {
        let implied;
        let grants = match self.grants {
            Some(g) => g,
            None => {
                implied = Grant::implied_by_omitted();
                &implied
            }
        };
        grants.iter().map(grant_text).collect()
    }

    fn line(&self) -> String {
        let origin = if self.member.is_generated() {
            format!(" ({})", self.origin())
        } else {
            String::new()
        };
        format!(
            "    {}{origin} role {} pool {} grants: {}",
            self.name(),
            self.role(),
            self.pool(),
            self.rights()
        )
    }

    /// What `next` changes, one line for each part, or nothing.
    fn changes(&self, next: &Seat<'_>) -> Lines {
        let mut lines = Vec::new();
        for (part, before, after) in [
            ("role", self.role(), next.role()),
            ("pool", self.pool(), next.pool()),
            ("origin", self.origin(), next.origin()),
        ] {
            if before != after {
                lines.push(format!("      {part}: {before} -> {after}"));
            }
        }
        let (before, after) = (self.rights(), next.rights());
        if before != after {
            let same = self.holds() == next.holds();
            let note = if same { " (the same rights)" } else { "" };
            lines.push(format!("      grants before: {before}"));
            lines.push(format!("      grants after{note}: {after}"));
        }
        lines
    }
}

/// The settings of a policy that no single member has: label and text, defaults written out.
fn settings(policy: &Policy) -> Vec<(&'static str, String)> {
    let c = policy.concurrency();
    let (sp, given) = match policy.spawn_policy() {
        Some(sp) => (sp.clone(), "given"),
        None => (SpawnPolicy::default(), "absent: defaults"),
    };
    let SpawnPolicy {
        auto_approve,
        max_generated_members,
        max_depth,
        allowed_pools,
        rate,
        out_of_policy,
    } = sp;
    let pools: Vec<String> = allowed_pools
        .iter()
        .map(|p| pool_text(Some(p), &c.pools))
        .collect();
    let rate = rate.map(|r| format!("{} per {} minutes", r.max_spawns, r.window_minutes));
    vec![
        (
            "contact_members",
            list(policy.contact_members().iter().map(|m| quoted(m.as_str()))),
        ),
        (
            "orchestrator",
            match policy.orchestrator() {
                None => "(none) (display only)".to_owned(),
                Some(m) => format!("{} (display only)", quoted(m.as_str())),
            },
        ),
        (
            "pool caps",
            format!(
                "{} (any other pool is uncapped)",
                list(
                    c.pools
                        .iter()
                        .map(|(p, cap)| format!("{} {cap}", quoted(p.as_str())))
                )
            ),
        ),
        ("expiry_minutes", c.expiry_minutes.to_string()),
        (
            "spawn_policy",
            format!(
                "({given}) auto_approve {auto_approve} max_generated_members {max_generated_members} \
                 max_depth {max_depth} allowed_pools [{}] rate {} out_of_policy {}",
                pools.join(", "),
                or_none(rate),
                out_of_policy.as_str()
            ),
        ),
    ]
}

/// Roles that no member has: they give nobody anything, but the policy names them.
fn unused_roles(policy: &Policy) -> BTreeMap<String, String> {
    let used: BTreeSet<_> = policy.members().map(|m| &m.role).collect();
    let roles = policy.to_parts().roles;
    let unused = roles.iter().filter(|r| !used.contains(&r.id));
    unused
        .map(|r| {
            let grants = grants_text(r.grants.as_deref());
            (quoted(r.id.as_str()), grants)
        })
        .collect()
}

fn role_lines(roles: &BTreeMap<String, String>) -> Lines {
    let lines = roles.iter().map(|(id, g)| format!("    {id} grants: {g}"));
    let mut lines: Lines = lines.collect();
    if !lines.is_empty() {
        lines.insert(0, "  Roles that no member has:".to_owned());
    }
    lines
}

fn valid(policy: &wire::PolicyWire) -> Result<Policy, String> {
    policy
        .to_core()
        .map_err(|e| format!("request file: the policy is invalid: {e:?}"))
}

/// The members of a list, with their number in its heading.
fn counted(heading: &str, lines: Lines) -> Lines {
    let mut out = vec![field(heading, lines.len())];
    out.extend(lines);
    out
}

// ------------------------------------------------------------------ swarm.create, swarm.register

/// The authority a `swarm.create` definition grants, with every omitted default written out
/// (SPEC §15.5 "Gate", R3 #104 item 5). A definition the kernel would refuse (an invalid
/// policy, generated members, a plan entry other than a `create` with a
/// kind) has no summary.
pub fn create_summary(params: &Map<String, Value>) -> Result<Lines, String> {
    let p: SwarmCreateParams = serde_json::from_value(Value::Object(params.clone()))
        .map_err(|e| format!("request file: params: {e}"))?;
    create_lines(p)
}

fn create_lines(p: SwarmCreateParams) -> Result<Lines, String> {
    let SwarmCreateParams {
        operation_id: _, // in the head
        registration,
        policy,
        plan,
    } = p;
    let policy = valid(&policy)?;
    if policy.has_generated_members() {
        return Err("request file: the policy names generated members".into());
    }
    let CreateRegistrationWire {
        locator,
        team_id,
        title,
        placement,
    } = registration;
    let mut lines = vec![
        "  The new Swarm is kernel from its start and never switches (SPEC §15.5).".to_owned(),
        natural_key(locator.as_str(), team_id.0.as_str()),
        field("title", or_none(title.map(|t| quoted(t.as_str())))),
        field("placement", or_none(placement.map(|p| quoted(p.as_str())))),
        "  members:".to_owned(),
    ];
    lines.extend(policy.members().map(|m| Seat::of(&policy, m).line()));
    lines.extend(role_lines(&unused_roles(&policy)));
    lines.extend(settings(&policy).into_iter().map(|(l, v)| field(l, v)));
    let plan = plan.unwrap_or_default();
    lines.push(field("plan", format!("{} entries", plan.len())));
    for e in &plan {
        if !matches!((&e.action, &e.binding_kind), (PlanAction::Create, Some(_))) {
            return Err(
                "request file: every plan entry must be a create with a binding_kind".into(),
            );
        }
        lines.push(plan_line(e));
    }
    Ok(lines)
}

fn natural_key(locator: &str, team: &str) -> String {
    field(
        "natural key",
        format!("locator {} team_id {}", quoted(locator), quoted(team)),
    )
}

fn register_lines<S: ControlStore>(store: &S, p: SwarmRegisterParams) -> Result<Lines, String> {
    let SwarmRegisterParams {
        locator,
        team_id,
        operation_id: _, // in the head
        registration,
    } = p;
    let there = store
        .swarm_id_by_key(locator.as_str(), &team_id.0)
        .map_err(unreadable)?;
    let mut lines = vec![
        natural_key(locator.as_str(), team_id.0.as_str()),
        field(
            "registers",
            there.map_or("a new Swarm".to_owned(), |s| {
                format!("nothing: {s} has this natural key, and it stays as it is")
            }),
        ),
    ];
    match registration {
        None => lines.push(field("registration", "(none)")),
        Some(RegistrationWire {
            project_ref,
            workspace_ref,
            team_title,
        }) => {
            lines.push(field("title", quoted(team_title.as_str())));
            let refs = refs_text(project_ref.as_str(), workspace_ref.as_str());
            lines.push(field("registration", refs));
        }
    }
    Ok(lines)
}

// ------------------------------------------------------------------ policy.commit

fn commit_lines<S: Store>(
    service: &Service<S>,
    p: PolicyCommitParams,
    facts: &Facts,
) -> Result<Body, String> {
    let PolicyCommitParams {
        swarm_id,
        expected_revision,
        digest,
        policy,
        operation_id: _, // in the head
        plan,
        publication,
        workspace,
    } = p;
    let store = service.store();
    let swarm = swarm_id.0;
    let record = authority_of(store, &swarm)?;
    let next = valid(&policy)?;
    let revision = store.policy(&swarm).map_err(unreadable)?;
    let revision = revision.map_or(0, |r| r.revision);
    if expected_revision.get() != revision {
        return Err(format!(
            "expected_revision is {}, but the committed policy has revision {revision}, so there \
             is nothing to approve",
            expected_revision.get()
        ));
    }
    let committed = service.committed_policy(&swarm).map_err(unreadable)?;
    let Facts::Policy { adopted, returning } = facts else {
        return Err(unreadable(()));
    };
    let seat = |id: &MemberId| next.member(id).map(|m| Seat::of(&next, m));

    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut unchanged = 0_usize;
    for m in committed.iter().flat_map(Policy::members) {
        let before = committed.as_ref().map(|c| Seat::of(c, m));
        let Some(before) = before else { continue };
        match seat(&m.id) {
            None => removed.push(before.line()),
            Some(after) => match before.changes(&after) {
                parts if parts.is_empty() => unchanged = unchanged.saturating_add(1),
                parts => {
                    let mut text = vec![format!("    {}", before.name())];
                    text.extend(parts);
                    changed.push(text.join("\n"));
                }
            },
        }
    }
    let ending = service.ended_by(&swarm, &next).map_err(unreadable)?;
    let mut ended = Vec::new();
    for m in &ending {
        ended.push(format!(
            "    {} generated by {}",
            quoted(m.member_id.as_str()),
            quoted(m.parent.as_str())
        ));
    }
    let mut back = Vec::new();
    for id in returning {
        let Some(seat) = seat(id) else { continue };
        let mail = open_mail(store, &swarm, id)?;
        let mut text = format!(
            "{}\n      had this name before and keeps its history; open mail: {mail}",
            seat.line()
        );
        // An open session under the name would go on as that of the member.
        if let Some(kept) = kept_session(store, &swarm, id)? {
            text = format!("{text}\n{kept}");
        }
        back.push(text);
    }
    let mut taken = Vec::new();
    let no_caps = BTreeMap::new();
    let caps = committed.as_ref().map(|c| &c.concurrency().pools);
    let caps = caps.unwrap_or(&no_caps);
    let rights = service.rights_before(&swarm, adopted).map_err(unreadable)?;
    let below = service.staying_below(&swarm, &next, adopted);
    let below = below.map_err(unreadable)?;
    if rights.len() != adopted.len() || below.len() != adopted.len() {
        return Err(unreadable(()));
    }
    for ((a, before), below) in adopted.iter().zip(&rights).zip(&below) {
        let Some(seat) = seat(&a.member) else {
            continue;
        };
        taken.push(adopted_text(
            store,
            &swarm,
            a,
            (before, caps),
            &seat,
            below,
        )?);
    }
    let known = |id: &MemberId| {
        committed.as_ref().is_some_and(|c| c.member(id).is_some())
            || returning.contains(id)
            || adopted.iter().any(|a| a.member == *id)
    };
    let added = next.members().filter(|m| !known(&m.id));
    let added: Lines = added.map(|m| Seat::of(&next, m).line()).collect();
    let plan = plan.map(|p| p.iter().map(plan_line).collect::<Lines>());

    let numbers = [
        ("removed", removed.len()),
        ("ended with them now", ended.len()),
        ("changed", changed.len()),
        ("coming back", back.len()),
        ("adopted", taken.len()),
        ("added", added.len()),
        ("plan entries", plan.as_ref().map_or(0, Vec::len)),
    ];
    let mut lines = vec![
        swarm_line(&record),
        field("authority", record.authority),
        field(
            "revision",
            format!("{revision} -> {}", revision.saturating_add(1)),
        ),
    ];
    lines.extend(counted("removed", removed));
    if !ended.is_empty() {
        lines.push(
            "  ended with them, and everything below them when the change is made:".to_owned(),
        );
        lines.extend(ended);
    }
    lines.extend(counted("changed", changed));
    lines.extend(counted("coming back", back));
    lines.extend(counted("adopted", taken));
    lines.extend(counted("added", added));
    lines.push(field("unchanged", format!("{unchanged} members")));

    let (roles, old) = (
        unused_roles(&next),
        committed.as_ref().map(unused_roles).unwrap_or_default(),
    );
    if roles == old {
        lines.push(field("other Roles", "unchanged"));
    } else {
        lines.push(field("other Roles", "changed"));
        for (id, grants) in old.iter().filter(|(id, _)| !roles.contains_key(*id)) {
            lines.push(format!(
                "    {id} before, without a member; grants: {grants}"
            ));
        }
        lines.extend(role_lines(&roles));
    }
    let old = committed.as_ref().map(settings).unwrap_or_default();
    for (n, (label, after)) in settings(&next).into_iter().enumerate() {
        match old.get(n) {
            Some((_, before)) if *before == after => lines.push(field(label, "unchanged")),
            Some((_, before)) => {
                lines.push(field(label, "changed"));
                lines.push(format!("    before: {before}"));
                lines.push(format!("    after:  {after}"));
            }
            None => lines.push(field(label, after)),
        }
    }
    if record.is_kernel() {
        let closed = service.proposals_closed_by(&swarm, &next, &ending);
        lines.push(field(
            "closes",
            format!("{} pending proposals", closed.map_err(unreadable)?),
        ));
    }
    match plan {
        None => lines.push(field("plan", "(none)")),
        Some(entries) => lines.extend(counted("plan entries", entries)),
    }
    lines.push(match publication {
        None => field("publication", "(none)"),
        Some(PublicationWire {
            publication_digest,
            binding_kind,
            replay_key,
        }) => field(
            "publication",
            format!(
                "digest {} binding_kind {} replay_key {}",
                publication_digest.as_str(),
                quoted(binding_kind.0.as_str()),
                quoted(replay_key.0.as_str())
            ),
        ),
    });
    lines.push(match workspace {
        None => field("workspace", "(none)"),
        Some(WorkspaceWire {
            project_ref,
            binding_kind,
            replay_key,
        }) => field(
            "workspace",
            format!(
                "a new one for project_ref {} binding_kind {} replay_key {}",
                quoted(project_ref.as_str()),
                quoted(binding_kind.0.as_str()),
                quoted(replay_key.0.as_str())
            ),
        ),
    });
    lines.push(field(
        "digest",
        format!(
            "{} (given by the caller, not checked by the kernel)",
            digest.as_str()
        ),
    ));
    let numbers: Vec<String> = numbers.iter().map(|(l, n)| format!("{l} {n}")).collect();
    Ok(Body {
        lines: split(lines),
        last: vec![field("in short", numbers.join(", "))],
    })
}

/// Entries of a list are one item each, also when they have several lines.
fn split(lines: Lines) -> Lines {
    let each = lines.iter().flat_map(|l| l.split('\n'));
    each.map(str::to_owned).collect()
}

/// How many messages `member` will find: those that `message.inbox` shows (SPEC §15.9).
fn open_mail<S: Store>(store: &S, swarm: &SwarmId, member: &MemberId) -> Result<usize, String> {
    let open = [
        DeliveryState::Queued,
        DeliveryState::Dispatching,
        DeliveryState::HandedOff,
        DeliveryState::Uncertain,
    ];
    let open = store.deliveries_in(swarm, &open).map_err(unreadable)?;
    Ok(open.iter().filter(|d| d.recipient == *member).count())
}

/// A running agent that becomes a configured member.
fn adopted_text<S: Store>(
    store: &S,
    swarm: &SwarmId,
    a: &Adopted,
    (before, caps): (&RightsBefore, &BTreeMap<PoolId, u32>),
    seat: &Seat<'_>,
    below: &[MemberId],
) -> Result<String, String> {
    let mut lines = vec![
        seat.line(),
        format!(
            "      now generated by {} (generation {}); it goes on with the rights above",
            quoted(a.parent.as_str()),
            a.generation
        ),
        format!(
            "      until now: pool {} grants: {}",
            pool_text(before.pool.as_ref(), caps),
            grants_text(before.grants.as_deref())
        ),
    ];
    let kept = kept_session(store, swarm, &a.member)?;
    lines.push(kept.unwrap_or_else(|| "      no session yet".to_owned()));
    lines.push(format!("      {}", launch_of(store, swarm, a)?));
    if !below.is_empty() {
        lines.push(format!(
            "      these stay below it as things are now, with no more than its rights: {}",
            list(below.iter().map(|m| quoted(m.as_str())))
        ));
    }
    Ok(lines.join("\n"))
}

/// The session that a member of the new policy has already, and what can act in it.
fn kept_session<S: Store>(
    store: &S,
    swarm: &SwarmId,
    member: &MemberId,
) -> Result<Option<String>, String> {
    let Some(s) = store.current_session(swarm, member).map_err(unreadable)? else {
        return Ok(None);
    };
    let live = store.live_credentials(swarm, &s.session_id);
    let live = live.map_err(unreadable)?;
    let free = live.iter().filter(|c| c.ceiling.is_none()).count();
    Ok(Some(format!(
        "      keeps session {} and {} live credentials, {free} of them without a ceiling",
        session_text(&s),
        live.len()
    )))
}

/// The launch that the member runs with, or the one that waits for its first session.
fn launch_of<S: Store>(store: &S, swarm: &SwarmId, a: &Adopted) -> Result<String, String> {
    let bound = store
        .approved_launch(swarm, &a.member, a.generation)
        .map_err(unreadable)?;
    if let Some(l) = bound {
        return Ok(format!("runs {}", launch_text(&l.launch)));
    }
    let open = store.open_intents(swarm).map_err(unreadable)?;
    let create = open.into_iter().find(|i| {
        i.member.as_ref() == Some(&a.member)
            && i.generation == Some(a.generation)
            && i.kind == IntentKind::Create
    });
    Ok(match create.and_then(|i| i.launch) {
        Some(l) => format!("will start {}", launch_text(&l)),
        None => "launch not recorded".to_owned(),
    })
}

// ------------------------------------------------------------------ member.approve

fn approve_lines<S: Store>(service: &Service<S>, p: MemberApproveParams) -> Result<Lines, String> {
    let MemberApproveParams {
        swarm_id,
        proposal_id,
        proposal_digest,
        operation_id: _, // in the head
    } = p;
    let store = service.store();
    let record = authority_of(store, &swarm_id.0)?;
    let found = store.proposal(&proposal_id.0).map_err(unreadable)?;
    let found = found
        .filter(|x| x.swarm == swarm_id.0)
        .ok_or("the request names a proposal that this Swarm does not have")?;
    if Digest::sha256(&found.proposal_digest) != proposal_digest {
        return Err("proposal_digest is not the one of this proposal".into());
    }
    if found.state != ProposalState::Pending {
        return Err(format!(
            "the proposal is not open any more: {}",
            found.state
        ));
    }
    let left = found.expires_at.0.saturating_sub(service.wall().0);
    if left == 0 {
        return Err("the proposal has expired".into());
    }
    let Proposal {
        proposal_id,
        swarm: _, // in its own line
        parent,
        member_id,
        pool,
        binding_kind,
        grants_json,
        depth,
        request_digest,
        launch,
        replay_key,
        reasons,
        proposal_digest,
        state: _, // pending
        created_at: _,
        expires_at: _, // as the time that is left
        decided_at: _,
        decided_by: _,
        decision_auth: _,
        decision_grant: _,
        asked_by: _, // not a part of the request
    } = found;
    let grants: Vec<GrantWire> = serde_json::from_slice(&grants_json).map_err(unreadable)?;
    let grants: Result<Vec<Grant>, _> = grants.iter().map(grant_to_core).collect();
    let grants = grants.map_err(unreadable)?;
    let minutes = left.div_ceil(60_000);
    let policy = service.committed_policy(&swarm_id.0).map_err(unreadable)?;
    let policy = policy.ok_or("this Swarm has no policy")?;
    Ok(vec![
        swarm_line(&record),
        field("proposal", proposal_id),
        field(
            "new member",
            format!(
                "{} generated by {} at depth {depth}",
                quoted(member_id.as_str()),
                quoted(parent.as_str())
            ),
        ),
        field(
            "pool",
            pool_text(pool.as_ref(), &policy.concurrency().pools),
        ),
        field("binding kind", quoted(binding_kind.as_str())),
        field("grants", grants_text(Some(&grants))),
        field("launch", launch_text(&launch)),
        field("spawn request", format!("sha256:{}", hex(&request_digest))),
        field("replay_key", quoted(replay_key.as_str())),
        field(
            "outside policy",
            list(reasons.iter().map(|r| r.as_str().to_owned())),
        ),
        field(
            "expires",
            format!("in about {} h {} min", minutes / 60, minutes % 60),
        ),
        field("digest", format!("sha256:{}", hex(&proposal_digest))),
    ])
}

// ------------------------------------------------------------------ intent.resolve, delivery.resolve

/// How far an attempt got, in the words that the grant is bound to.
fn progress(state: &str, outcome_unknown: bool, lease_epoch: u64) -> String {
    let unknown = if outcome_unknown {
        ", its outcome is not known"
    } else {
        ""
    };
    format!("{state}, attempt {lease_epoch}{unknown}")
}

fn duplicate_text(accept: Option<bool>) -> String {
    match accept {
        Some(v) => yes(v).to_owned(),
        None => "no (absent)".to_owned(),
    }
}

fn intent_lines<S: Store>(service: &Service<S>, p: IntentResolveParams) -> Result<Lines, String> {
    let store = service.store();
    let IntentResolveParams {
        intent_id,
        action,
        accept_duplicate,
        operation_id: _, // in the head
    } = p;
    let i: Intent = store
        .intent(&intent_id.0)
        .map_err(unreadable)?
        .ok_or("the request names an intent that this kernel does not have")?;
    let record = authority_of(store, &i.swarm)?;
    let abandon = action == lifecycle::ResolveAction::Abandon;
    if action == lifecycle::ResolveAction::Retry
        && i.state == IntentState::Uncertain
        && accept_duplicate != Some(true)
        && swarm_kernel_server::approval::intent_retry_requires_duplicate(&i)
    {
        return Err("retry requires accept_duplicate because the last driver did not declare idempotence; use abandon to close the intent".to_owned());
    }
    let cleanup = i.kind == IntentKind::Cleanup;
    let (action, effect) = match action {
        lifecycle::ResolveAction::Abandon if i.state.is_terminal() => {
            return Err(format!("the intent is over: {}", i.state));
        }
        lifecycle::ResolveAction::Retry if i.state != IntentState::Uncertain => {
            return Err(format!(
                "only an uncertain intent can be retried; this one is {}",
                i.state
            ));
        }
        lifecycle::ResolveAction::Abandon => (
            "abandon",
            // Its state is not bound: a driver may go on with it, also after the call
            // (SPEC §12.4).
            if cleanup {
                "The intent ends as failed, however far it got by then: a driver that has it may \
                 still finish it. Otherwise what it was to clean up stays."
            } else {
                "The intent ends as failed, however far it got by then: a driver that has it may \
                 still finish it. What it started or left running stays."
            },
        ),
        lifecycle::ResolveAction::Retry => (
            "retry",
            "A driver carries the intent out again. What the last attempt did may happen twice.",
        ),
    };
    let mut lines = vec![
        swarm_line(&record),
        field("intent", i.intent_id),
        field("kind", format!("{} (origin {})", i.kind, i.origin)),
        field(
            "member",
            or_none(i.member.as_ref().map(|m| quoted(m.as_str()))),
        ),
        field(
            "state",
            progress(i.state.as_str(), i.outcome_unknown, i.lease_epoch),
        ),
        field("binding kind", quoted(&i.binding_kind.to_string())),
        field(
            "effect domain",
            match &i.pin {
                // A `cleanup` is there because of what an earlier intent may have left, and
                // carries the domain of that one from the start (SPEC §15.8).
                _ if !cleanup && !intent_may_have_run(i.state, i.outcome_unknown) => {
                    "none, nothing is left of an attempt".to_owned()
                }
                Some(d) => format!("{} kind {}", d.principal, quoted(&d.kind.to_string())),
                None => "not known".to_owned(),
            },
        ),
    ];
    if let Some(s) = &i.expected_session {
        let text = format!("{} epoch {}", s.session_id, s.epoch);
        lines.push(field("session", text));
    }
    if let Some(b) = &i.binding {
        let native = String::from_utf8_lossy(b);
        lines.push(field("native object", quoted(&native)));
    }
    if let Some(l) = &i.launch {
        lines.push(field("launch", launch_text(l)));
    }
    if let Some(p) = &i.placement {
        let text = match p {
            PlacementRecord::Opaque(text) => quoted(text),
            PlacementRecord::Paseo(p, _) => refs_text(&p.project_ref, &p.workspace_ref),
        };
        lines.push(field("placement", text));
    }
    if let Some(r) = &i.ext.project_ref {
        lines.push(field("project_ref", quoted(r)));
    }
    if let Some(d) = &i.ext.publication_digest {
        lines.push(field("publication", format!("sha256:{}", hex(d))));
    }
    lines.push(field("action", action));
    lines.push(field("duplicate", duplicate_text(accept_duplicate)));
    lines.push(format!("  {effect}"));
    if abandon {
        let waiting = service.ends_with(&i).map_err(unreadable)?;
        let waiting = waiting.iter().map(|w| {
            let member = w.member.as_ref().map(|m| quoted(m.as_str()));
            format!("    {} for member {}", w.kind, or_none(member))
        });
        lines.extend(counted("ends with it", waiting.collect()));
        // Only the `create` of a generated member has a generation, and it is open only until
        // that member has a session.
        if i.kind == IntentKind::Create && i.generation.is_some() {
            lines.push(
                "  The member is left without a session: it ends at its admission deadline, unless \
                 a new create or session.open gives it one before then."
                    .to_owned(),
            );
        }
    }
    Ok(lines)
}

fn delivery_lines<S: Store>(
    service: &Service<S>,
    p: DeliveryResolveParams,
) -> Result<Lines, String> {
    let store = service.store();
    let DeliveryResolveParams {
        swarm_id,
        delivery_id,
        action,
        accept_duplicate,
        operation_id: _, // in the head
    } = p;
    let again = action == wire::ResolveAction::Requeue;
    let (action, effect) = match action {
        wire::ResolveAction::Cancel => return Err("a cancel needs no approval".to_owned()),
        wire::ResolveAction::Abandon => (
            "abandon",
            "The delivery ends as failed. The recipient may have seen the message.",
        ),
        wire::ResolveAction::Requeue => (
            "requeue",
            "The message is delivered again. The recipient may see it twice.",
        ),
    };
    let record = authority_of(store, &swarm_id.0)?;
    let d = store.delivery(&delivery_id.0).map_err(unreadable)?;
    let d = d
        .filter(|d| d.message_id.swarm == swarm_id.0)
        .ok_or("the request names a delivery that this Swarm does not have")?;
    if d.status.state != DeliveryState::Uncertain {
        return Err(format!(
            "only an uncertain delivery can be resolved; this one is {}",
            d.status.state.as_str()
        ));
    }
    if swarm_kernel_core::binding::stranded_expiry_due(
        d.status,
        &d.domain,
        d.expires_at,
        service.wall(),
    ) {
        return Err("the deadline has passed for this stranded delivery".to_owned());
    }
    let why = if !again {
        None
    } else {
        service.requeue_refusal(&d).map_err(unreadable)?
    };
    if let Some(why) = why {
        let (from, to) = (quoted(d.sender.as_str()), quoted(d.recipient.as_str()));
        let why = match why {
            KernelError::Refused(Reason::OwnerChanged) => {
                format!("{to} has not had the session that it was handed to all the time since")
            }
            KernelError::NotFound => format!("its recipient {to} is no member any more"),
            KernelError::Refused(Reason::NotLive) => {
                format!("its sender {from} was removed after it sent it")
            }
            _ => format!("its sender {from} may no longer write to {to}"),
        };
        return Err(format!(
            "the message cannot be delivered again: {why}. To close the delivery, use the \
             action abandon"
        ));
    }
    if again
        && accept_duplicate != Some(true)
        && swarm_kernel_server::approval::delivery_requeue_requires_duplicate(&d)
    {
        return Err("requeue requires accept_duplicate because the last driver did not declare idempotence; use abandon to close the delivery".to_owned());
    }
    Ok(vec![
        swarm_line(&record),
        field("delivery", d.delivery_id),
        field("from", quoted(d.sender.as_str())),
        field("to", quoted(d.recipient.as_str())),
        field(
            "state",
            progress(
                d.status.state.as_str(),
                d.status.outcome_unknown,
                d.lease_epoch,
            ),
        ),
        field("action", action),
        field("duplicate", duplicate_text(accept_duplicate)),
        format!("  {effect}"),
    ])
}

// ------------------------------------------------------------------ placement.change

fn placement_lines<S: AuthorityStore>(
    store: &S,
    p: PlacementChangeParams,
) -> Result<Lines, String> {
    let PlacementChangeParams {
        swarm_id,
        expected_placement_revision,
        placement,
        rebind,
        operation_id: _, // in the head
    } = p;
    let record = authority_of(store, &swarm_id.0)?;
    let revision = record.placement_revision;
    if expected_placement_revision.get() != revision {
        return Err(format!(
            "expected_placement_revision is {}, but the placement has revision {revision}, so \
             there is nothing to approve",
            expected_placement_revision.get()
        ));
    }
    let now = record.ext.placement.as_ref();
    let mut lines = vec![
        swarm_line(&record),
        field(
            "revision",
            format!("{revision} -> {}", revision.saturating_add(1)),
        ),
        field(
            "placement now",
            or_none(now.map(|p| refs_text(&p.project_ref, &p.workspace_ref))),
        ),
        field("new placement", placement_text(&placement)),
    ];
    let entries = rebind.iter().map(
        |RebindEntryWire {
             member_id,
             expected_session,
             replay_key,
         }| {
            format!(
                "    {} session {} replay_key {}",
                quoted(member_id.0.as_str()),
                session_ref(expected_session),
                quoted(replay_key.0.as_str())
            )
        },
    );
    lines.extend(counted("moves", entries.collect()));
    Ok(lines)
}

// ------------------------------------------------------------------ shadow.window.*

fn window_open_lines<S: Store>(store: &S, p: ShadowWindowOpenParams) -> Result<Lines, String> {
    let ShadowWindowOpenParams {
        swarm_id,
        observer,
        operation_id: _, // in the head
        policy_revision,
        control_revision,
        mode_revision,
        trust,
        scope,
        observed_from,
    } = p;
    let Trust {
        host,
        operator_approved_baseline,
        members_sandboxed,
    } = trust;
    let record = authority_of(store, &swarm_id.0)?;
    let open = store.open_window_of(&swarm_id.0).map_err(unreadable)?;
    let host = serde_json::to_value(host).map_err(|_| "the request cannot be shown")?;
    Ok(vec![
        swarm_line(&record),
        field("observer", observer.0),
        field(
            "revisions",
            format!(
                "policy {} control {} mode {}",
                policy_revision.get(),
                control_revision.get(),
                mode_revision.get()
            ),
        ),
        field(
            "trust",
            format!(
                "host {host} operator_approved_baseline {operator_approved_baseline} \
                 members_sandboxed {members_sandboxed}"
            ),
        ),
        field(
            "scope",
            or_none(scope.map(
                |WindowScope {
                     project_ref,
                     workspace_ref,
                 }| refs_text(project_ref.as_str(), workspace_ref.as_str()),
            )),
        ),
        field(
            "observed_from",
            observed_from.map_or("(absent: from the opening on)".to_owned(), |t| {
                t.get().to_string()
            }),
        ),
        field(
            "closes",
            open.map_or("no window".to_owned(), |w| {
                format!("the open window {}", w.window_id)
            }),
        ),
    ])
}

/// The window, its Swarm and what it holds.
fn window_lines<S: Store>(store: &S, id: &WindowId, wanted: WindowState) -> Result<Lines, String> {
    let w: WindowRecord = store
        .shadow_window(id)
        .map_err(unreadable)?
        .ok_or("the request names a comparison window that this kernel does not have")?;
    if w.state != wanted {
        return Err(format!(
            "the window is {}, not {}, so there is nothing to approve",
            w.state.as_str(),
            wanted.as_str()
        ));
    }
    let record = authority_of(store, &w.swarm)?;
    Ok(vec![
        swarm_line(&record),
        field("window", w.window_id),
        field("state", w.state.as_str()),
        field("observations", w.observations),
    ])
}

fn window_close_lines<S: Store>(store: &S, p: ShadowWindowCloseParams) -> Result<Lines, String> {
    let ShadowWindowCloseParams {
        window_id,
        operation_id: _, // in the head
        reason,
    } = p;
    let mut lines = window_lines(store, &window_id.0, WindowState::Open)?;
    lines.push(field("reason", quoted(reason.as_str())));
    lines.push("  The window takes no more observations.".to_owned());
    Ok(lines)
}

fn window_discard_lines<S: Store>(
    store: &S,
    p: ShadowWindowDiscardParams,
) -> Result<Lines, String> {
    let ShadowWindowDiscardParams {
        window_id,
        operation_id: _, // in the head
    } = p;
    let mut lines = window_lines(store, &window_id.0, WindowState::Closed)?;
    lines.push("  Its observations are deleted.".to_owned());
    Ok(lines)
}

// ------------------------------------------------------------------ swarm.mode.begin

fn begin_lines<S: Store>(
    service: &Service<S>,
    operator: &OperatorId,
    p: SwarmModeBeginParams,
) -> Result<Lines, String> {
    let store = service.store();
    let record = authority_of(store, &p.swarm_id.0)?;
    // The call would refuse the same, with the approval already spent.
    service
        .check_begin(operator, &p)
        .map_err(|e| format!("the kernel would refuse this call now: {}", refusal(&e)))?;
    let SwarmModeBeginParams {
        swarm_id,
        operation_id: _, // in the head
        to,
        native_mode,
        expected_mode_revision,
        expected_policy_revision,
        expected_lineage_revision,
        expected_placement_revision,
        expected_driver_epoch,
        drain_timeout_ms,
        host,
        manifest_digest,
        manifest_count,
        placement,
        import,
        parentless_generated,
        resulting_policy_digest,
        confirmed_differences,
        drivers,
        last_native_seq,
    } = p;
    let swarm = swarm_id.0;
    let HostWire {
        control_revision,
        worker_ref,
        barrier,
    } = host;
    let BarrierWire {
        closed_at_ms,
        last_admission_ms,
        workers_quiesced,
    } = barrier;
    let number = |n: Option<Uint53>| or_none(n.map(|n| n.get().to_string()));
    let mut expected = vec![
        format!("mode_revision {}", expected_mode_revision.get()),
        format!("policy_revision {}", expected_policy_revision.get()),
    ];
    // Only toward `kernel`.
    for (name, value) in [
        ("placement_revision", expected_placement_revision),
        ("lineage_revision", expected_lineage_revision),
        ("driver_epoch", expected_driver_epoch),
    ] {
        expected.extend(value.map(|v| format!("{name} {}", v.get())));
    }
    let mut lines = vec![
        swarm_line(&record),
        field("switch", format!("{} -> {}", record.authority, to.0)),
    ];
    if let Some(mode) = native_mode {
        lines.push(field("native_mode", mode.0));
    }
    lines.extend([
        field("expected", expected.join(" ")),
        field("drain", format!("{} ms", drain_timeout_ms.get())),
        field(
            "host",
            format!(
                "control_revision {} worker_ref {} closed_at_ms {} last_admission_ms {} \
                 workers_quiesced {}",
                control_revision.get(),
                quoted(worker_ref.as_str()),
                closed_at_ms.get(),
                number(last_admission_ms),
                yes(workers_quiesced)
            ),
        ),
    ]);
    // A session whose row cannot be read is in no count.
    let damaged = store.damaged_sessions(&swarm, SessionsOf::All);
    if !damaged.map_err(unreadable)?.is_empty() {
        return Err(unreadable(()));
    }
    let open = service.open_now(&swarm).map_err(unreadable)?;
    let Some(import) = import else {
        lines.extend(to_native_lines(&open));
        return Ok(lines);
    };

    let (policy, imported) = service.after_switch(&swarm).map_err(unreadable)?;
    lines.extend([
        field(
            "manifest",
            format!(
                "count {} digest {}",
                number(manifest_count),
                or_none(manifest_digest.map(|d| d.as_str().to_owned()))
            ),
        ),
        "    What is open on the native path. The host reports how each item ended; the kernel \
         checks only that every item has a report."
            .to_owned(),
        field("placement", or_none(placement.as_ref().map(placement_text))),
        field(
            "last_native_seq",
            format!(
                "{}; messages are numbered after it, or after the kernel's own last number when \
                 that is higher",
                number(last_native_seq)
            ),
        ),
        "  From the commit on the kernel enforces this policy:".to_owned(),
        field(
            "new policy",
            or_none(resulting_policy_digest.map(|d| d.as_str().to_owned())),
        ),
    ]);
    lines.extend(counted(
        "members",
        policy
            .members()
            .map(|m| Seat::of(&policy, m).line())
            .collect(),
    ));
    lines.extend(role_lines(&unused_roles(&policy)));
    lines.extend(settings(&policy).into_iter().map(|(l, v)| field(l, v)));

    // `check_begin` has compared the list with the policy.
    if import.len() != imported.len() {
        return Err(unreadable(()));
    }
    let mut taken = Vec::new();
    for i in &imported {
        taken.push(import_text(store, &swarm, i, &policy.concurrency().pools)?);
    }
    lines.extend(split(counted("import", taken)));
    lines.push(field(
        "parentless_generated",
        parentless_generated.map_or(0, |l| l.len()),
    ));
    let differences = confirmed_differences.unwrap_or_default();
    lines.extend(counted(
        "confirmed_differences",
        differences
            .iter()
            .map(|d| format!("    {}: {}", d.0, difference_text(d.0)))
            .collect(),
    ));
    let drivers = drivers.unwrap_or_default();
    let several = !drivers.is_empty();
    lines.extend(counted(
        "drivers",
        drivers.iter().map(|d| format!("    {}", d.0)).collect(),
    ));
    lines.push(
        if several {
            "    Each of them may be given any member. Until the commit, whoever holds the \
             operator's token chooses which driver gets which member, without another approval. \
             A member may also get none; an imported one then ends when its admission \
             deadline passes."
        } else {
            "    No member gets a session with the commit."
        }
        .to_owned(),
    );
    lines.extend(without_session(&imported, several));
    let window = store.open_window_of(&swarm).map_err(unreadable)?;
    lines.extend([
        field("open now", open_text(&open)),
        "    It can change until the commit. The commit ends every session, intent and generated \
         member that is there before it. Only the sessions that the commit itself binds are open \
         afterwards. The kernel refuses the commit while a message of an earlier time under the \
         kernel still waits, and delivers none of them afterwards: what is uncertain stays so."
            .to_owned(),
        field(
            "closes",
            window.map_or("no shadow window".to_owned(), |w| {
                format!("the open shadow window {}", w.window_id)
            }),
        ),
    ]);
    Ok(lines)
}

/// What becomes of an imported member that gets no session, and whom it takes along: everybody
/// below it, also one that has a session (SPEC §14.6). `said`: the first half is said already.
fn without_session(imported: &[Imported], said: bool) -> Lines {
    let mut each = Vec::new();
    for top in imported {
        let mut below = BTreeSet::from([&top.member.member_id]);
        // Every pass goes one level down or is the last.
        loop {
            let known = below.len();
            for i in imported {
                if below.contains(&i.member.parent) {
                    below.insert(&i.member.member_id);
                }
            }
            if below.len() == known {
                break;
            }
        }
        below.remove(&top.member.member_id);
        if !below.is_empty() {
            let below: Vec<String> = below.iter().map(|m| quoted(m.as_str())).collect();
            let top = quoted(top.member.member_id.as_str());
            each.push(format!(
                "      without a session for {top} these end too: {}",
                below.join(" ")
            ));
        }
    }
    if imported.is_empty() || said && each.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![
        "    An imported member that has no session when its admission deadline passes ends, and \
         every generated member below it ends with it, also one that has a session."
            .to_owned(),
    ];
    lines.extend(each);
    lines
}

/// What a switch to `native` does with everything that is open. Agents and drivers change the
/// numbers, so they are not bound: the text says what happens to whatever is there.
fn to_native_lines(open: &OpenNow) -> Lines {
    vec![
        field("open now", open_text(open)),
        "    Everything that is open at the call is settled this way, also what is added after \
         this approval:"
            .to_owned(),
        "    From the call on nothing new is admitted, and every pending proposal is superseded. \
         Drivers may finish what is open until the drain ends."
            .to_owned(),
        "    Then a message that still waits expires, and one that a driver may have delivered is \
         uncertain. An intent that waits for a driver fails, also when an earlier try may have \
         run; one that a driver has is uncertain. What is uncertain already stays so. Every \
         session ends."
            .to_owned(),
        "    The kernel sends nothing again. The native host takes over the members, the \
         generated ones too."
            .to_owned(),
    ]
}

fn open_text(open: &OpenNow) -> String {
    let OpenNow {
        messages,
        intents,
        proposals,
        generated,
        sessions,
    } = open;
    format!(
        "messages {messages} intents {intents} pending proposals {proposals} generated members \
         {generated} sessions {sessions}"
    )
}

/// The pool of a member, and whether nothing limits it: `caps` are those of the policy that
/// the member lives under (SPEC §15.6).
fn pool_text(pool: Option<&PoolId>, caps: &BTreeMap<PoolId, u32>) -> String {
    match pool {
        Some(p) if caps.contains_key(p) => quoted(p.as_str()),
        Some(p) => format!("{} (no cap: uncapped)", quoted(p.as_str())),
        None => "(none: uncapped)".to_owned(),
    }
}

/// A generated member of the native path, as it goes on under the kernel.
fn import_text<S: Store>(
    store: &S,
    swarm: &SwarmId,
    i: &Imported,
    caps: &BTreeMap<PoolId, u32>,
) -> Result<String, String> {
    let Imported {
        member,
        grants,
        before,
    } = i;
    let mut lines = vec![format!(
        "    {} generated by {} depth {} pool {} grants: {}",
        quoted(member.member_id.as_str()),
        quoted(member.parent.as_str()),
        member.depth,
        pool_text(member.pool.as_ref(), caps),
        grants_text(grants.as_deref())
    )];
    if let Some(b) = before {
        let end = match b.terminated_reason {
            Some(reason) if b.is_terminated() => format!("ended: {reason}"),
            None if b.is_terminated() => "ended".to_owned(),
            _ => "not ended; the commit ends it".to_owned(),
        };
        // Another pool has another limit, and without one there is none.
        let pool = match &b.pool {
            Some(p) if b.pool != member.pool => format!(", last pool {}", pool_text(Some(p), caps)),
            _ => String::new(),
        };
        lines.push(format!(
            "      had this name before under the kernel, last as generation {} ({end}){pool}",
            b.generation
        ));
    }
    let mail = open_mail(store, swarm, &member.member_id)?;
    if before.is_some() || mail > 0 {
        lines.push(format!("      open mail now: {mail}"));
    }
    Ok(lines.join("\n"))
}

/// What the operator accepts with a confirmed difference (SPEC §13.5).
fn difference_text(d: ConfirmedDifference) -> &'static str {
    match d {
        ConfirmedDifference::MemberLevelLeaseAuthorization => {
            "a waiting message that the native path drops, because its sender or recipient was \
             bound again or is not live, or the placement is missing, is delivered"
        }
        ConfirmedDifference::LabelRoutingRecovery => {
            "a message from a member that lost its binding is refused, and one to it waits for \
             its next session, where the native path finds the member by its label"
        }
        ConfirmedDifference::ManualApprovalPending => {
            "a spawn that waits for a human on the native path is decided by the spawn_policy \
             above"
        }
        ConfirmedDifference::RoundRobinOrder => {
            "waiting messages may be delivered in another order"
        }
        ConfirmedDifference::NativeProviderBlock => {
            "the pool caps above decide when a message has to wait, and not the caps of the \
             native path"
        }
    }
}

/// The reason of a refusal, and its text.
fn refusal(e: &KernelError) -> String {
    match e {
        KernelError::Refused(reason) => reason.to_string(),
        e => e.to_string(),
    }
}

// ------------------------------------------------------------------ session.*

fn issue_lines<S: ControlStore + AuthorityStore>(
    store: &S,
    p: SessionCredentialIssueParams,
) -> Result<Lines, String> {
    let SessionCredentialIssueParams {
        swarm_id,
        session: named,
        ceiling,
        ttl_ms,
        operation_id: _, // in the head
    } = p;
    let swarm = swarm_line(&authority_of(store, &swarm_id.0)?);
    let session = store
        .session(&named.session_id.0)
        .map_err(unreadable)?
        .filter(|s| s.swarm == swarm_id.0 && s.epoch.get() == named.epoch.get())
        .ok_or("the request names a session that this Swarm does not have")?;
    let current = store
        .current_session(&session.swarm, &session.member)
        .map_err(unreadable)?;
    if current.as_ref() != Some(&session) {
        return Err("the request names a session that is no longer current".into());
    }
    let mut lines = vec![
        ACTS.to_owned(),
        swarm,
        field("member_id", quoted(session.member.as_str())),
        field("session", session_text(&session)),
    ];
    lines.extend(credential_lines(ceiling.as_deref(), ttl_ms)?);
    Ok(lines)
}

fn open_lines<S: Store>(service: &Service<S>, p: SessionOpenParams) -> Result<Lines, String> {
    let SessionOpenParams {
        swarm_id,
        member_id,
        expected_session,
        credential,
        operation_id: _, // in the head
    } = p;
    let store = service.store();
    let (swarm, member) = (swarm_id.0, member_id.0);
    let title = swarm_line(&authority_of(store, &swarm)?);
    // Somebody else could get a name that is free now, and the session with it.
    let who = match service.openable(&swarm, &member).map_err(unreadable)? {
        Some(Openable::Configured) => "configured member".to_owned(),
        Some(Openable::Generated { parent }) => {
            format!("generated member of {}", quoted(parent.as_str()))
        }
        None => return Err("the request names a member that this Swarm does not have now".into()),
    };
    let current = store.current_session(&swarm, &member).map_err(unreadable)?;
    let named = expected_session.map(|s| (s.session_id.0, s.epoch.get()));
    // The kernel would refuse the call, and the human would approve a replacement
    // other than the one shown.
    if current.as_ref().map(|s| (s.session_id, s.epoch.get())) != named {
        return Err("expected_session is not the member's current session".into());
    }
    let mut lines = Vec::new();
    if credential.is_some() {
        lines.push(ACTS.to_owned());
    }
    lines.extend([
        title,
        field("member_id", format!("{} ({who})", quoted(member.as_str()))),
        field("session", "a new pull-only session"),
        field("replaces", or_nobody(current.as_ref())),
    ]);
    // What would have given the member a session ends with the call, unless a driver may have
    // begun with it: that is for the operator to settle first (SPEC §15.4).
    let open = store.open_intents(&swarm).map_err(unreadable)?;
    for i in open
        .iter()
        .filter(|i| i.member.as_ref() == Some(&member) && i.kind.completes_by_bind())
    {
        let then = if intent_may_have_run(i.state, i.outcome_unknown) {
            "the call is refused until it is settled"
        } else {
            "it ends without being carried out, unless a driver takes it first: then the call is \
             refused"
        };
        let state = progress(i.state.as_str(), i.outcome_unknown, i.lease_epoch);
        lines.push(field(
            "open work",
            format!("{} {}, now {state}; {then}", i.kind, i.intent_id),
        ));
    }
    match credential {
        Some(OpenCredential { ceiling, ttl_ms }) => {
            lines.extend(credential_lines(ceiling.as_deref(), ttl_ms)?);
        }
        None => lines.push(field("credential", "none is issued")),
    }
    Ok(lines)
}

fn or_nobody(session: Option<&SessionRecord>) -> String {
    session.map_or("none".to_owned(), session_text)
}
