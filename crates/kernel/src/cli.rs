//! Argument parsing (SPEC §12.3): `swarm-kernel [--home <abs path>] <command>
//! [<subcommand>] [options]`. Each option takes its value as the next argument. An
//! unknown option, a repeated option or a missing value is an error.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use swarm_kernel_client::tools::{MAX_RESULT_BYTES, MIN_RESULT_BYTES, RESULT_BYTES};
use swarm_kernel_core::ids::{
    CredentialId, DeliveryId, IntentId, MemberId, ProposalId, SwarmId, ThreadId,
};
use swarm_kernel_core::lineage::{IntentState, ProposalState};
use swarm_kernel_proto::audit::AuditListParams;
use swarm_kernel_proto::handshake::PrincipalKind;
use swarm_kernel_proto::text::{Cursor, Digest, Positive, Str};
use swarm_kernel_proto::{lifecycle, wire};

/// Whether a command opens the ledger itself, without a running kernel.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Ledger {
    Opens,
    No,
}

/// Every command of the binary. [`parse`] refuses one that is not here, so a test that
/// goes through this list misses none.
pub const COMMANDS: [(&str, Ledger); 57] = [
    ("serve", Ledger::Opens),
    ("status", Ledger::No),
    ("version", Ledger::No),
    ("mcp", Ledger::No),
    ("agent send", Ledger::No),
    ("agent inbox", Ledger::No),
    ("agent read", Ledger::No),
    ("agent ack", Ledger::No),
    ("agent info", Ledger::No),
    ("agent key", Ledger::No),
    ("principal create", Ledger::Opens),
    ("principal rotate", Ledger::Opens),
    ("principal revoke", Ledger::Opens),
    ("principal list", Ledger::Opens),
    ("audit list", Ledger::No),
    ("audit show", Ledger::Opens),
    ("credential list", Ledger::No),
    ("credential show", Ledger::Opens),
    ("credential revoke", Ledger::No),
    ("credential issue", Ledger::Opens),
    ("approvals list", Ledger::No),
    ("member approve", Ledger::Opens),
    ("member reject", Ledger::No),
    ("delivery abandon", Ledger::Opens),
    ("delivery requeue", Ledger::Opens),
    ("delivery cancel", Ledger::No),
    ("intent abandon", Ledger::Opens),
    ("intent retry", Ledger::Opens),
    ("policy get", Ledger::No),
    ("policy commit", Ledger::Opens),
    ("swarm create", Ledger::Opens),
    ("swarm list", Ledger::No),
    ("swarm status", Ledger::No),
    ("swarm stop", Ledger::No),
    ("message list", Ledger::No),
    ("message get", Ledger::No),
    ("member list", Ledger::No),
    ("member proposals", Ledger::No),
    ("member remove", Ledger::No),
    ("member reset", Ledger::No),
    ("member release", Ledger::No),
    ("intent list", Ledger::No),
    ("session list", Ledger::Opens),
    ("session open", Ledger::Opens),
    ("session end", Ledger::No),
    ("session accept", Ledger::Opens),
    ("operator passphrase set", Ledger::Opens),
    ("operator passphrase change", Ledger::Opens),
    ("operator passphrase recover", Ledger::Opens),
    ("operator passphrase status", Ledger::Opens),
    ("operator approve", Ledger::Opens),
    ("swarm downgrade", Ledger::Opens),
    ("swarm downgrade prepare", Ledger::Opens),
    ("swarm adopt", Ledger::Opens),
    ("swarm show", Ledger::Opens),
    ("swarm receipt show", Ledger::Opens),
    ("swarm receipt consume", Ledger::Opens),
];

/// What an error of an `agent` command may name: the options of all of them, and the two inputs
/// that only the tools have (SPEC §12.8).
const AGENT_OPTIONS: [&str; 11] = [
    "--credential-file",
    "--result-bytes",
    "--file",
    "--thread-id",
    "--cursor",
    "--limit",
    "--message-id",
    "--offset",
    "--after",
    "--again",
    "--unread-ok",
];

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    /// The MCP server of one agent (SPEC §12.7).
    Mcp {
        credential_file: PathBuf,
        result_bytes: usize,
    },
    /// One call of an agent (SPEC §12.8).
    Agent(AgentCall),
    OnlineOperator(OperatorCall),
    OperatorRead(OperatorReadCall),
    GatedOperator(GatedCall),
    ApprovalsList {
        token_file: PathBuf,
        swarm: Option<SwarmId>,
        text: bool,
    },
    AgentKey,
    /// The help of one agent command, or of all.
    AgentHelp(Option<String>),
    Create {
        kind: PrincipalKind,
        /// The parent operator of a driver or observer.
        operator: Option<String>,
        token_file: Option<PathBuf>,
    },
    Rotate {
        id: String,
        token_file: Option<PathBuf>,
        /// Its token was stolen: end what it issued too (SPEC §12.2).
        leaked: bool,
    },
    Revoke {
        id: String,
        /// Its token was stolen: end what the holder set in motion too (SPEC §12.2).
        leaked: bool,
    },
    List,
    /// `audit show` (SPEC §12.3).
    AuditShow {
        swarm: Option<SwarmId>,
        limit: usize,
        /// Only events with a lower number.
        before: Option<i64>,
    },
    /// `credential show` (SPEC §12.3).
    CredentialShow {
        swarm: Option<String>,
        issuer: Option<String>,
        /// Also those that have ended.
        all: bool,
    },
    /// `session list` (SPEC §12.3).
    Sessions {
        swarm: String,
    },
    /// `session accept` (SPEC §12.3): ends the suspension that a leaked token left.
    AcceptSessions {
        operator: String,
        swarm: String,
        /// None: every suspended one.
        members: Vec<String>,
    },
    Status,
    Version,
    /// `operator passphrase set|change|recover|status` (SPEC §12.4).
    Passphrase {
        action: PassphraseAction,
        id: String,
    },
    /// `operator approve` (SPEC §12.4).
    Approve {
        request: PathBuf,
        expect_digest: Option<Digest>,
        receipt: Option<PathBuf>,
        ttl_seconds: Option<String>,
    },
    /// `swarm downgrade` (SPEC §12.5): the offline downgrade.
    Downgrade {
        request: PathBuf,
        receipt: PathBuf,
    },
    /// `swarm downgrade prepare` (SPEC §12.5): writes the request file.
    Prepare {
        swarm: String,
        native_mode: String,
        operation_id: String,
        out: PathBuf,
    },
    /// `swarm adopt` (SPEC §12.6): the offline adoption.
    Adopt {
        operator: String,
        swarm: String,
    },
    /// `swarm show` (SPEC §12.3).
    Show {
        swarm: String,
    },
    /// `swarm receipt show` (EXT-PASEO §12.5).
    ReceiptShow {
        receipt_id: String,
    },
    /// `swarm receipt consume` (SPEC §12.5).
    ReceiptConsume {
        receipt_id: String,
        swarm: String,
        operation_id: String,
        digest: String,
        consumer_operation_id: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct OperatorCall {
    pub token_file: PathBuf,
    pub swarm: SwarmId,
    pub text: bool,
    pub action: OperatorAction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperatorAction {
    PolicyGet { out: Option<PathBuf> },
    RevokeCredential(CredentialId),
    RevokeMember(MemberId),
    RejectProposal(ProposalId),
    Change(OperatorChange),
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperatorChange {
    Cancel(DeliveryId),
    Remove(MemberId),
    Stop,
    Reset(MemberId),
    Release(MemberId),
    End(MemberId),
}

#[derive(Debug, PartialEq, Eq)]
pub struct OperatorReadCall {
    pub token_file: PathBuf,
    pub text: bool,
    pub read: OperatorRead,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperatorRead {
    Swarms,
    SwarmStatus(SwarmId),
    Members(SwarmId),
    Proposals(SwarmId, Option<ProposalState>),
    Intents(SwarmId, Option<IntentState>),
    Messages(wire::MessageListParams),
    Message(wire::MessageIdWire),
    /// One page of `audit.list`.
    Audit(AuditListParams),
    /// All pages of `credential.list`; `true` also shows those that have ended.
    Credentials(SwarmId, bool),
}

#[derive(Debug, PartialEq, Eq)]
pub struct GatedCall {
    pub target: GatedTarget,
    pub token_file: PathBuf,
    pub text: bool,
    pub input: GatedInput,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GatedTarget {
    Create,
    Commit(Option<SwarmId>),
    Open(SwarmId, MemberId),
    Issue(SwarmId, MemberId),
    Approve(Option<SwarmId>, Option<ProposalId>),
    Delivery(Option<SwarmId>, Option<DeliveryId>, wire::ResolveAction),
    Intent(Option<IntentId>, lifecycle::ResolveAction),
}

#[derive(Debug, PartialEq, Eq)]
pub enum GatedInput {
    File {
        path: PathBuf,
        prepare: Option<PathBuf>,
    },
    Request(PathBuf),
    CredentialOutput(PathBuf),
    Decision {
        prepare: Option<PathBuf>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct AgentCall {
    /// Without it, a variable names the file.
    pub credential_file: Option<String>,
    pub result_bytes: usize,
    /// Lines for a human in place of JSON.
    pub text: bool,
    pub input: AgentInput,
}

/// The tool that does the work, and where its input is.
#[derive(Debug, PartialEq, Eq)]
pub enum AgentInput {
    /// In the options.
    Options(&'static str, Map<String, Value>),
    /// One JSON object in this file, or on stdin.
    Json(&'static str, Option<PathBuf>),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum PassphraseAction {
    Set,
    Change { new_recovery_code: bool },
    Recover,
    Status,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    pub home: Option<String>,
    pub command: Command,
}

/// The arguments of this process, without the program name. The error does not repeat one.
pub fn arguments() -> Result<Vec<String>, String> {
    let texts = std::env::args_os().skip(1).map(OsString::into_string);
    texts
        .collect::<Result<_, _>>()
        .map_err(|_| "an argument is not UTF-8".into())
}

/// Parses `args` (without the program name).
pub fn parse(args: &[String]) -> Result<Invocation, String> {
    let mut rest = args.iter().map(String::as_str).peekable();
    let mut home = None;
    if rest.peek() == Some(&"--home") {
        rest.next();
        home = Some(rest.next().ok_or("--home needs a value")?.to_owned());
    }
    let command = rest.next().ok_or("missing command")?;
    let words: Vec<&str> = rest.collect();
    let (sub, opts) = match command {
        "principal" => {
            let (sub, opts) = words.split_first().ok_or("missing principal subcommand")?;
            (Some(*sub), opts)
        }
        "audit" | "credential" | "policy" | "approvals" | "member" | "delivery" | "intent"
        | "message" => {
            let (sub, opts) = words
                .split_first()
                .ok_or_else(|| format!("missing {command} subcommand"))?;
            (Some(*sub), opts)
        }
        "session" => {
            let (sub, opts) = words.split_first().ok_or("missing session subcommand")?;
            (Some(*sub), opts)
        }
        "agent" => {
            let missing = "missing agent subcommand, see `swarm-kernel agent --help`";
            let (sub, opts) = words.split_first().ok_or(missing)?;
            let known = COMMANDS
                .iter()
                .any(|(name, _)| name.strip_prefix("agent ") == Some(*sub));
            if opts == ["--help"] && known || *sub == "--help" && opts.is_empty() {
                let of = known.then(|| (*sub).to_owned());
                let command = Command::AgentHelp(of);
                return Ok(Invocation { home, command });
            }
            (Some(*sub), opts)
        }
        "operator" => match words.split_first() {
            Some((&"passphrase", rest)) => {
                let (action, opts) = rest.split_first().ok_or("missing passphrase subcommand")?;
                (Some(*action), opts)
            }
            Some((&"approve", opts)) => (Some("approve"), opts),
            Some((other, _)) => return Err(format!("unknown operator subcommand {other}")),
            None => return Err("missing operator subcommand".into()),
        },
        "swarm" => match words.split_first() {
            Some((&"create", opts)) => (Some("create"), opts),
            Some((&"list", opts)) => (Some("list"), opts),
            Some((&"status", opts)) => (Some("status"), opts),
            Some((&"stop", opts)) => (Some("stop"), opts),
            Some((&"downgrade", opts)) => match opts.split_first() {
                Some((&"prepare", opts)) => (Some("downgrade prepare"), opts),
                _ => (Some("downgrade"), opts),
            },
            Some((&"adopt", opts)) => (Some("adopt"), opts),
            Some((&"show", opts)) => (Some("show"), opts),
            Some((&"receipt", rest)) => match rest.split_first() {
                Some((&"show", opts)) => (Some("receipt show"), opts),
                Some((&"consume", opts)) => (Some("receipt consume"), opts),
                Some((other, _)) => return Err(format!("unknown receipt subcommand {other}")),
                None => return Err("missing receipt subcommand".into()),
            },
            Some((other, _)) => return Err(format!("unknown swarm subcommand {other}")),
            None => return Err("missing swarm subcommand".into()),
        },
        _ => (None, words.as_slice()),
    };
    // The options that take no value (SPEC §12.3).
    let is_flag = |w: &str| {
        matches!(
            (command, sub, w),
            ("operator", _, "--new-recovery-code")
                | ("principal", Some("rotate" | "revoke"), "--leaked")
                | ("credential", Some("list" | "show"), "--all")
                | ("credential", Some("list" | "revoke" | "issue"), "--text")
                | ("approvals" | "audit", Some("list"), "--text")
                | (
                    "member",
                    Some(
                        "approve"
                            | "reject"
                            | "list"
                            | "proposals"
                            | "remove"
                            | "reset"
                            | "release"
                    ),
                    "--text"
                )
                | ("delivery", Some("abandon" | "requeue" | "cancel"), "--text")
                | ("intent", Some("abandon" | "retry" | "list"), "--text")
                | ("session", Some("open" | "end"), "--text")
                | ("policy", Some("get" | "commit"), "--text")
                | (
                    "swarm",
                    Some("create" | "list" | "status" | "stop"),
                    "--text"
                )
                | ("message", Some("get" | "list"), "--text")
                | ("session", Some("accept"), "--all")
                | (
                    "agent",
                    Some("send" | "inbox" | "read" | "ack" | "info"),
                    "--text"
                )
        )
    };
    let mut flags = Vec::new();
    let opts: Vec<&str> = opts
        .iter()
        .copied()
        .filter(|w| {
            let flag = is_flag(w);
            if flag {
                flags.push(*w);
            }
            !flag
        })
        .collect();
    if let Some(flag) = (flags.iter().enumerate())
        .find_map(|(n, flag)| flags.get(..n)?.contains(flag).then_some(flag))
    {
        return Err(format!("{flag} is repeated"));
    }
    // The options that may come more than once.
    let several = match (command, sub) {
        ("session", Some("accept")) => Some("--member"),
        ("agent", Some("ack")) => Some("--message-id"),
        _ => None,
    };
    let mut members = Vec::new();
    let mut opts = opts;
    if let Some(several) = several {
        let mut left = Vec::new();
        let mut it = opts.into_iter();
        while let Some(name) = it.next() {
            let value = it.next();
            if name == several {
                let member = value.ok_or(format!("{several} needs a value"))?.to_owned();
                if several == "--member" && members.contains(&member) {
                    return Err(format!("--member {member} is repeated"));
                }
                members.push(member);
            } else {
                left.push(name);
                left.extend(value);
            }
        }
        opts = left;
    }
    // Errors get into logs, and what stands here may be the text of a message. So the errors for
    // an agent repeat no word that is not in the list.
    let strange = |name: &&str| !AGENT_OPTIONS.contains(name);
    if command == "agent" && opts.iter().step_by(2).any(strange) {
        return Err(
            "an argument is no option of `swarm-kernel agent`, see `swarm-kernel agent --help`; \
             the text of a message goes into the input"
                .into(),
        );
    }
    let options = options(&opts)?;
    let allow = |names: &[&str]| -> Result<(), String> {
        match options.keys().find(|k| !names.contains(k)) {
            Some(k) => Err(format!("unknown option {k}")),
            None => Ok(()),
        }
    };
    let get = |name: &str| options.get(name).map(|v| (*v).to_owned());
    let first = match (command, sub) {
        ("operator", Some("set" | "change" | "recover" | "status")) => "operator passphrase",
        _ => command,
    };
    let command = match (command, sub) {
        ("serve", None) => {
            allow(&[])?;
            Command::Serve
        }
        ("status", None) => {
            allow(&[])?;
            Command::Status
        }
        ("version", None) => {
            allow(&[])?;
            Command::Version
        }
        ("mcp", None) => {
            allow(&["--credential-file", "--result-bytes"])?;
            let file = get("--credential-file").ok_or("--credential-file is required")?;
            let credential_file = PathBuf::from(file);
            if !credential_file.is_absolute() {
                return Err("--credential-file needs an absolute path".into());
            }
            Command::Mcp {
                credential_file,
                result_bytes: result_bytes(get("--result-bytes"))?,
            }
        }
        ("agent", Some("key")) => {
            allow(&[])?;
            Command::AgentKey
        }
        ("agent", Some(sub)) => {
            // Each option is the input of that name of the tool (SPEC §12.7).
            let (tool, own): (_, &[&str]) = match sub {
                "send" => ("swarm_send", &["--file"]),
                "inbox" => ("swarm_inbox", &["--thread-id", "--cursor", "--limit"]),
                "read" => ("swarm_read", &["--message-id", "--offset"]),
                "ack" => ("swarm_ack", &[]),
                "info" => ("swarm_info", &["--after"]),
                _ => return Err("unknown agent subcommand, see `swarm-kernel agent --help`".into()),
            };
            allow(&[&["--credential-file", "--result-bytes"], own].concat())?;
            let input = if sub == "send" {
                AgentInput::Json(tool, get("--file").map(PathBuf::from))
            } else {
                let mut input = Map::new();
                for name in own {
                    let Some(text) = get(name) else { continue };
                    // What is no number goes on as it is, and is refused with the others.
                    let value = match (*name, text.parse::<u64>()) {
                        ("--limit" | "--offset", Ok(n)) => json!(n),
                        _ => json!(text),
                    };
                    let name = name.trim_start_matches('-').replace('-', "_");
                    input.insert(name, value);
                }
                if sub == "ack" {
                    input.insert("message_ids".into(), json!(members));
                }
                AgentInput::Options(tool, input)
            };
            Command::Agent(AgentCall {
                credential_file: get("--credential-file"),
                result_bytes: result_bytes(get("--result-bytes"))?,
                text: flags.contains(&"--text"),
                input,
            })
        }
        ("principal", Some("create")) => {
            allow(&["--kind", "--operator", "--token-file"])?;
            let kind = get("--kind").ok_or("--kind is required")?;
            let operator = get("--operator");
            let kind = match (kind.as_str(), &operator) {
                ("operator", None) => PrincipalKind::Operator,
                ("driver", Some(_)) => PrincipalKind::Driver,
                ("observer", Some(_)) => PrincipalKind::Observer,
                ("operator", Some(_)) => {
                    return Err("--operator is only for drivers and observers".into());
                }
                ("driver" | "observer", None) => {
                    return Err(format!("a {kind} needs --operator"));
                }
                _ => return Err("--kind is operator, driver or observer".into()),
            };
            Command::Create {
                kind,
                operator,
                token_file: get("--token-file").map(PathBuf::from),
            }
        }
        ("principal", Some("rotate")) => {
            allow(&["--id", "--token-file"])?;
            Command::Rotate {
                id: get("--id").ok_or("--id is required")?,
                token_file: get("--token-file").map(PathBuf::from),
                leaked: !flags.is_empty(),
            }
        }
        ("principal", Some("revoke")) => {
            allow(&["--id"])?;
            Command::Revoke {
                id: get("--id").ok_or("--id is required")?,
                leaked: !flags.is_empty(),
            }
        }
        ("principal", Some("list")) => {
            allow(&[])?;
            Command::List
        }
        ("principal", Some(other)) => return Err(format!("unknown principal subcommand {other}")),
        ("swarm", Some("create")) | ("policy", Some("commit")) => {
            allow(&[
                "--swarm",
                "--token-file",
                "--file",
                "--prepare",
                "--request",
            ])?;
            let input = match (get("--file"), get("--prepare"), get("--request")) {
                (Some(path), prepare, None) => GatedInput::File {
                    path: path.into(),
                    prepare: prepare.map(PathBuf::from),
                },
                (None, None, Some(path)) => GatedInput::Request(path.into()),
                _ => return Err("give --file with optional --prepare, or give --request".into()),
            };
            let swarm = get("--swarm")
                .map(|id| id.parse())
                .transpose()
                .map_err(|_| "invalid --swarm ID")?;
            let target = if command == "swarm" {
                if swarm.is_some() {
                    return Err("swarm create does not take --swarm".into());
                }
                GatedTarget::Create
            } else {
                if swarm.is_none() && matches!(input, GatedInput::File { .. }) {
                    return Err("--swarm is required with policy commit --file".into());
                }
                GatedTarget::Commit(swarm)
            };
            Command::GatedOperator(GatedCall {
                target,
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                input,
            })
        }
        ("member", Some("approve"))
        | ("delivery", Some("abandon" | "requeue"))
        | ("intent", Some("abandon" | "retry")) => {
            let prepare = get("--prepare").map(PathBuf::from);
            let request = get("--request").map(PathBuf::from);
            if prepare.is_some() && request.is_some() {
                return Err("give at most one of --prepare and --request".into());
            }
            let swarm = get("--swarm")
                .map(|id| id.parse())
                .transpose()
                .map_err(|_| "invalid --swarm ID")?;
            let target = match command {
                "member" => {
                    allow(&[
                        "--token-file",
                        "--swarm",
                        "--proposal",
                        "--prepare",
                        "--request",
                    ])?;
                    let proposal = get("--proposal")
                        .map(|id| id.parse())
                        .transpose()
                        .map_err(|_| "invalid --proposal ID")?;
                    if request.is_none() && (swarm.is_none() || proposal.is_none()) {
                        return Err("member approve requires --swarm and --proposal".into());
                    }
                    GatedTarget::Approve(swarm, proposal)
                }
                "delivery" => {
                    allow(&[
                        "--token-file",
                        "--swarm",
                        "--delivery",
                        "--prepare",
                        "--request",
                    ])?;
                    let delivery = get("--delivery")
                        .map(|id| id.parse())
                        .transpose()
                        .map_err(|_| "invalid --delivery ID")?;
                    if request.is_none() && (swarm.is_none() || delivery.is_none()) {
                        return Err("delivery decisions require --swarm and --delivery".into());
                    }
                    let action = if sub == Some("abandon") {
                        wire::ResolveAction::Abandon
                    } else {
                        wire::ResolveAction::Requeue
                    };
                    GatedTarget::Delivery(swarm, delivery, action)
                }
                _ => {
                    allow(&["--token-file", "--intent", "--prepare", "--request"])?;
                    let intent = get("--intent")
                        .map(|id| id.parse())
                        .transpose()
                        .map_err(|_| "invalid --intent ID")?;
                    if request.is_none() && intent.is_none() {
                        return Err("intent decisions require --intent".into());
                    }
                    let action = if sub == Some("abandon") {
                        lifecycle::ResolveAction::Abandon
                    } else {
                        lifecycle::ResolveAction::Retry
                    };
                    GatedTarget::Intent(intent, action)
                }
            };
            Command::GatedOperator(GatedCall {
                target,
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                input: request.map_or(GatedInput::Decision { prepare }, GatedInput::Request),
            })
        }
        ("member", Some("reject")) => {
            allow(&["--token-file", "--swarm", "--proposal"])?;
            Command::OnlineOperator(OperatorCall {
                token_file: operator_token_file(get("--token-file"))?,
                swarm: get("--swarm")
                    .ok_or("--swarm is required")?
                    .parse()
                    .map_err(|_| "invalid --swarm ID")?,
                action: OperatorAction::RejectProposal(
                    get("--proposal")
                        .ok_or("--proposal is required")?
                        .parse()
                        .map_err(|_| "invalid --proposal ID")?,
                ),
                text: flags.contains(&"--text"),
            })
        }
        ("approvals", Some("list")) => {
            allow(&["--token-file", "--swarm"])?;
            Command::ApprovalsList {
                token_file: operator_token_file(get("--token-file"))?,
                swarm: get("--swarm")
                    .map(|id| id.parse())
                    .transpose()
                    .map_err(|_| "invalid --swarm ID")?,
                text: flags.contains(&"--text"),
            }
        }
        ("swarm", Some("list" | "status"))
        | ("member", Some("list" | "proposals"))
        | ("intent", Some("list"))
        | ("message", Some("list" | "get")) => {
            let read = operator_read(command, sub, get, allow)?;
            Command::OperatorRead(OperatorReadCall {
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                read,
            })
        }
        ("swarm", Some("stop"))
        | ("delivery", Some("cancel"))
        | ("member", Some("remove" | "reset" | "release"))
        | ("session", Some("end")) => {
            let change = operator_change(sub, get, allow)?;
            Command::OnlineOperator(OperatorCall {
                token_file: operator_token_file(get("--token-file"))?,
                swarm: get("--swarm")
                    .ok_or("--swarm is required")?
                    .parse()
                    .map_err(|_| "invalid --swarm ID")?,
                text: flags.contains(&"--text"),
                action: OperatorAction::Change(change),
            })
        }
        ("session", Some("open")) | ("credential", Some("issue")) => {
            if get("--prepare").is_some() || get("--request").is_some() {
                return Err("Commands that issue a token require one terminal command with --out; --prepare and --request cannot safely deliver a credential.".into());
            }
            allow(&["--swarm", "--member", "--token-file", "--out"])?;
            let swarm = get("--swarm")
                .ok_or("--swarm is required")?
                .parse()
                .map_err(|_| "invalid --swarm ID")?;
            let member = get("--member")
                .ok_or("--member is required")?
                .parse()
                .map_err(|_| "invalid --member ID")?;
            let target = if command == "session" {
                GatedTarget::Open(swarm, member)
            } else {
                GatedTarget::Issue(swarm, member)
            };
            Command::GatedOperator(GatedCall {
                target,
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                input: GatedInput::CredentialOutput(
                    get("--out").ok_or("--out is required")?.into(),
                ),
            })
        }
        ("policy", Some("get")) | ("credential", Some("revoke")) => {
            let action = if command == "policy" {
                allow(&["--swarm", "--token-file", "--out"])?;
                OperatorAction::PolicyGet {
                    out: get("--out").map(PathBuf::from),
                }
            } else {
                allow(&["--swarm", "--token-file", "--credential", "--member"])?;
                match (get("--credential"), get("--member")) {
                    (Some(id), None) => OperatorAction::RevokeCredential(
                        id.parse().map_err(|_| "invalid --credential ID")?,
                    ),
                    (None, Some(id)) => {
                        OperatorAction::RevokeMember(id.parse().map_err(|_| "invalid --member ID")?)
                    }
                    _ => return Err("give exactly one of --credential and --member".into()),
                }
            };
            let token_file = operator_token_file(get("--token-file"))?;
            Command::OnlineOperator(OperatorCall {
                token_file,
                swarm: get("--swarm")
                    .ok_or("--swarm is required")?
                    .parse()
                    .map_err(|_| "invalid --swarm ID")?,
                text: flags.contains(&"--text"),
                action,
            })
        }
        ("audit", Some("list")) => {
            allow(&["--token-file", "--swarm", "--limit", "--cursor"])?;
            Command::OperatorRead(OperatorReadCall {
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                read: audit_read(get)?,
            })
        }
        ("audit", Some("show")) => {
            allow(&["--swarm", "--limit", "--before"])?;
            let limit = get("--limit").map_or(Ok(AUDIT_DEFAULT), |n| n.parse());
            let before = get("--before").map(|n| n.parse::<i64>()).transpose();
            Command::AuditShow {
                swarm: get("--swarm")
                    .map(|id| id.parse())
                    .transpose()
                    .map_err(|_| "invalid --swarm ID")?,
                limit: limit
                    .ok()
                    .filter(|n| (1..=AUDIT_MAX).contains(n))
                    .ok_or(format!("give --limit from 1 to {AUDIT_MAX}"))?,
                before: before
                    .ok()
                    .filter(|n| n.is_none_or(|n| n >= 1))
                    .ok_or("give --before the id of an event")?,
            }
        }
        ("audit", Some(other)) => return Err(format!("unknown audit subcommand {other}")),
        ("credential", Some("list")) => {
            allow(&["--token-file", "--swarm"])?;
            Command::OperatorRead(OperatorReadCall {
                token_file: operator_token_file(get("--token-file"))?,
                text: flags.contains(&"--text"),
                read: OperatorRead::Credentials(required_swarm(&get)?, flags.contains(&"--all")),
            })
        }
        ("credential", Some("show")) => {
            allow(&["--swarm", "--issuer"])?;
            Command::CredentialShow {
                swarm: get("--swarm"),
                issuer: get("--issuer"),
                all: !flags.is_empty(),
            }
        }
        ("credential", Some(other)) => {
            return Err(format!("unknown credential subcommand {other}"));
        }
        ("session", Some("list")) => {
            allow(&["--swarm"])?;
            Command::Sessions {
                swarm: get("--swarm").ok_or("--swarm is required")?,
            }
        }
        ("session", Some("accept")) => {
            allow(&["--operator", "--swarm"])?;
            if members.is_empty() == flags.is_empty() {
                return Err("give --all, or --member once for each session".into());
            }
            Command::AcceptSessions {
                operator: get("--operator").ok_or("--operator is required")?,
                swarm: get("--swarm").ok_or("--swarm is required")?,
                members,
            }
        }
        ("session", Some(other)) => return Err(format!("unknown session subcommand {other}")),
        ("operator", Some(action @ ("set" | "change" | "recover" | "status"))) => {
            allow(&["--id"])?;
            if !flags.is_empty() && action != "change" {
                return Err("--new-recovery-code is only for passphrase change".into());
            }
            Command::Passphrase {
                action: match action {
                    "set" => PassphraseAction::Set,
                    "change" => PassphraseAction::Change {
                        new_recovery_code: !flags.is_empty(),
                    },
                    "recover" => PassphraseAction::Recover,
                    _ => PassphraseAction::Status,
                },
                id: get("--id").ok_or("--id is required")?,
            }
        }
        ("operator", Some("approve")) => {
            allow(&["--request", "--expect-digest", "--receipt", "--ttl-seconds"])?;
            if !flags.is_empty() {
                return Err("--new-recovery-code is only for passphrase change".into());
            }
            Command::Approve {
                request: get("--request").ok_or("--request is required")?.into(),
                expect_digest: get("--expect-digest")
                    .map(Digest::try_from)
                    .transpose()
                    .map_err(|_| "--expect-digest needs sha256: and 64 lowercase hex digits")?,
                receipt: get("--receipt").map(PathBuf::from),
                ttl_seconds: get("--ttl-seconds"),
            }
        }
        ("operator", Some(other)) => return Err(format!("unknown passphrase subcommand {other}")),
        ("swarm", Some("downgrade")) => {
            allow(&["--request", "--receipt"])?;
            Command::Downgrade {
                request: get("--request").ok_or("--request is required")?.into(),
                receipt: get("--receipt").ok_or("--receipt is required")?.into(),
            }
        }
        ("swarm", Some("downgrade prepare")) => {
            allow(&["--swarm", "--native-mode", "--operation-id", "--out"])?;
            Command::Prepare {
                swarm: get("--swarm").ok_or("--swarm is required")?,
                native_mode: get("--native-mode").ok_or("--native-mode is required")?,
                operation_id: get("--operation-id").ok_or("--operation-id is required")?,
                out: get("--out").ok_or("--out is required")?.into(),
            }
        }
        ("swarm", Some("adopt")) => {
            allow(&["--operator", "--swarm"])?;
            Command::Adopt {
                operator: get("--operator").ok_or("--operator is required")?,
                swarm: get("--swarm").ok_or("--swarm is required")?,
            }
        }
        ("swarm", Some("show")) => {
            allow(&["--swarm"])?;
            Command::Show {
                swarm: get("--swarm").ok_or("--swarm is required")?,
            }
        }
        ("swarm", Some("receipt show")) => {
            allow(&["--receipt-id"])?;
            Command::ReceiptShow {
                receipt_id: get("--receipt-id").ok_or("--receipt-id is required")?,
            }
        }
        ("swarm", Some("receipt consume")) => {
            allow(&[
                "--receipt-id",
                "--swarm",
                "--operation-id",
                "--digest",
                "--consumer-operation-id",
            ])?;
            Command::ReceiptConsume {
                receipt_id: get("--receipt-id").ok_or("--receipt-id is required")?,
                swarm: get("--swarm").ok_or("--swarm is required")?,
                operation_id: get("--operation-id").ok_or("--operation-id is required")?,
                digest: get("--digest").ok_or("--digest is required")?,
                consumer_operation_id: get("--consumer-operation-id")
                    .ok_or("--consumer-operation-id is required")?,
            }
        }
        (other, _) => return Err(format!("unknown command {other}")),
    };
    let name = match (first, sub) {
        (first, None) => first.to_owned(),
        (first, Some(sub)) => format!("{first} {sub}"),
    };
    if !COMMANDS.iter().any(|(known, _)| *known == name) {
        return Err(format!("unknown command {name}"));
    }
    Ok(Invocation { home, command })
}

fn operator_change(
    sub: Option<&str>,
    get: impl Fn(&str) -> Option<String>,
    allow: impl Fn(&[&str]) -> Result<(), String>,
) -> Result<OperatorChange, String> {
    let member = || -> Result<MemberId, String> {
        allow(&["--token-file", "--swarm", "--member"])?;
        get("--member")
            .ok_or("--member is required")?
            .parse()
            .map_err(|_| "invalid --member ID".into())
    };
    Ok(match sub {
        Some("stop") => {
            allow(&["--token-file", "--swarm"])?;
            OperatorChange::Stop
        }
        Some("cancel") => {
            allow(&["--token-file", "--swarm", "--delivery"])?;
            OperatorChange::Cancel(
                get("--delivery")
                    .ok_or("--delivery is required")?
                    .parse()
                    .map_err(|_| "invalid --delivery ID")?,
            )
        }
        Some("remove") => OperatorChange::Remove(member()?),
        Some("reset") => OperatorChange::Reset(member()?),
        Some("release") => OperatorChange::Release(member()?),
        Some("end") => OperatorChange::End(member()?),
        _ => return Err("unknown operator change".into()),
    })
}

fn operator_read(
    command: &str,
    sub: Option<&str>,
    get: impl Fn(&str) -> Option<String>,
    allow: impl Fn(&[&str]) -> Result<(), String>,
) -> Result<OperatorRead, String> {
    if (command, sub) == ("swarm", Some("list")) {
        allow(&["--token-file"])?;
        return Ok(OperatorRead::Swarms);
    }
    let swarm = get("--swarm")
        .ok_or("--swarm is required")?
        .parse()
        .map_err(|_| "invalid --swarm ID")?;
    let read = match (command, sub) {
        ("message", Some("get")) => {
            allow(&["--token-file", "--swarm", "--message-id"])?;
            let key = get("--message-id").ok_or("--message-id is required")?;
            let invalid = "give --message-id as <origin_node>:<origin_seq>";
            let (node, seq) = key.split_once(':').ok_or(invalid)?;
            let number = seq.parse::<u64>().map_err(|_| invalid)?;
            if number.to_string() != seq {
                return Err(invalid.into());
            }
            OperatorRead::Message(wire::MessageIdWire {
                swarm_id: Str(swarm),
                origin_node: Str(node.parse().map_err(|_| invalid)?),
                origin_seq: Positive::try_from(number).map_err(|_| invalid)?,
            })
        }
        ("message", Some("list")) => {
            allow(&["--token-file", "--swarm", "--thread", "--limit", "--cursor"])?;
            let limit = get("--limit")
                .map(|value| value.parse::<u8>())
                .transpose()
                .map_err(|_| "give --limit from 1 to 200")?;
            let thread = get("--thread")
                .map(|value| value.parse::<ThreadId>().map(Str))
                .transpose()
                .map_err(|_| "invalid --thread ID")?;
            let cursor = get("--cursor")
                .map(Cursor::try_from)
                .transpose()
                .map_err(|_| "invalid --cursor")?;
            let params = wire::MessageListParams {
                swarm_id: Str(swarm),
                viewer: None,
                thread_id: thread,
                cursor,
                limit,
            };
            if !params.limit_valid() {
                return Err("give --limit from 1 to 200".into());
            }
            OperatorRead::Messages(params)
        }
        ("intent", Some("list")) => {
            allow(&["--token-file", "--swarm", "--state"])?;
            let state = get("--state")
                .map(|value| value.parse())
                .transpose()
                .map_err(|()| "invalid --state")?;
            OperatorRead::Intents(swarm, state)
        }
        ("member", Some("proposals")) => {
            allow(&["--token-file", "--swarm", "--state"])?;
            let state = get("--state")
                .map(|value| value.parse())
                .transpose()
                .map_err(|()| "invalid --state")?;
            OperatorRead::Proposals(swarm, state)
        }
        ("member", Some("list")) => {
            allow(&["--token-file", "--swarm"])?;
            OperatorRead::Members(swarm)
        }
        ("swarm", Some("status")) => {
            allow(&["--token-file", "--swarm"])?;
            OperatorRead::SwarmStatus(swarm)
        }
        _ => return Err("unknown operator read".into()),
    };
    Ok(read)
}

/// How many events `audit show` shows (SPEC §12.3).
const AUDIT_DEFAULT: usize = 50;
const AUDIT_MAX: usize = 1_000;

fn required_swarm(get: &impl Fn(&str) -> Option<String>) -> Result<SwarmId, String> {
    let swarm = get("--swarm").ok_or("--swarm is required")?;
    swarm.parse().map_err(|_| "invalid --swarm ID".to_owned())
}

fn audit_read(get: impl Fn(&str) -> Option<String>) -> Result<OperatorRead, String> {
    let limit = get("--limit")
        .map(|value| value.parse::<u16>())
        .transpose()
        .ok()
        .filter(|n| n.is_none_or(|n| (1..=AuditListParams::MAX_LIMIT).contains(&n)))
        .ok_or("give --limit from 1 to 200")?;
    Ok(OperatorRead::Audit(AuditListParams {
        swarm_id: Str(required_swarm(&get)?),
        limit,
        cursor: get("--cursor")
            .map(Cursor::try_from)
            .transpose()
            .map_err(|_| "invalid --cursor")?,
    }))
}

fn operator_token_file(path: Option<String>) -> Result<PathBuf, String> {
    let path = PathBuf::from(path.ok_or("--token-file is required")?);
    if !path.is_absolute() {
        return Err("--token-file needs an absolute path".into());
    }
    Ok(path)
}

fn result_bytes(option: Option<String>) -> Result<usize, String> {
    let allowed = MIN_RESULT_BYTES..=MAX_RESULT_BYTES;
    match option.map(|n| n.parse()) {
        None => Ok(RESULT_BYTES),
        Some(Ok(n)) if allowed.contains(&n) => Ok(n),
        Some(_) => Err(format!(
            "--result-bytes is {MIN_RESULT_BYTES} to {MAX_RESULT_BYTES}"
        )),
    }
}

fn options<'a>(words: &[&'a str]) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut out = BTreeMap::new();
    let mut it = words.iter();
    while let Some(name) = it.next() {
        if !name.starts_with("--") || name.contains('=') {
            return Err(format!("unexpected argument {name}"));
        }
        let value = it.next().ok_or(format!("{name} needs a value"))?;
        if out.insert(*name, *value).is_some() {
            return Err(format!("{name} is repeated"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Invocation, String> {
        parse(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn an_mcp_server_needs_an_absolute_path_and_a_size_in_range() {
        let start = |more: &[&str]| p(&[&["mcp"], more].concat()).map(|i| i.command);
        // "/run/c" has no drive and is therefore not absolute on Windows.
        let path = if cfg!(windows) { r"C:\run\c" } else { "/run/c" };
        let file = ["--credential-file", path];
        let mcp = |result_bytes| Command::Mcp {
            credential_file: path.into(),
            result_bytes,
        };
        assert_eq!(start(&file), Ok(mcp(16_384)));
        for (size, ok) in [
            ("8191", false),
            ("8192", true),
            ("1048576", true),
            ("1048577", false),
        ] {
            let got = start(&[&file[..], &["--result-bytes", size]].concat());
            assert_eq!(
                got,
                if ok {
                    Ok(mcp(size.parse().unwrap()))
                } else {
                    Err("--result-bytes is 8192 to 1048576".into())
                }
            );
        }
        assert!(start(&[]).is_err());
        assert!(start(&["--credential-file", "run/c"]).is_err());
        assert!(start(&[&file[..], &["--token", "x"]].concat()).is_err());
    }

    #[test]
    fn an_agent_command_passes_its_options_on_as_the_input_of_a_tool() {
        let agent = |more: &[&str]| p(&[&["agent"], more].concat()).map(|i| i.command);
        let call = |input| {
            Ok(Command::Agent(AgentCall {
                credential_file: None,
                result_bytes: 16_384,
                text: false,
                input,
            }))
        };
        let with = |tool, input: Value| {
            call(AgentInput::Options(
                tool,
                input.as_object().unwrap().clone(),
            ))
        };
        let json = |file: Option<&str>| call(AgentInput::Json("swarm_send", file.map(Into::into)));
        assert_eq!(agent(&["send"]), json(None));
        assert_eq!(agent(&["send", "--file", "a"]), json(Some("a")));
        assert_eq!(agent(&["info"]), with("swarm_info", json!({})));
        assert_eq!(
            agent(&["info", "--after", "7"]),
            with("swarm_info", json!({"after": "7"}))
        );
        assert_eq!(
            agent(&["inbox", "--limit", "7", "--thread-id", "8", "--cursor", "9"]),
            with(
                "swarm_inbox",
                json!({"limit": 7, "thread_id": "8", "cursor": "9"})
            )
        );
        assert_eq!(
            agent(&["read", "--message-id", "n:1", "--offset", "x"]),
            with("swarm_read", json!({"message_id": "n:1", "offset": "x"}))
        );
        assert_eq!(
            agent(&["ack", "--message-id", "n:1", "--message-id", "n:1"]),
            with("swarm_ack", json!({"message_ids": ["n:1", "n:1"]}))
        );
        let Ok(Command::Agent(all)) = agent(&[
            "info",
            "--text",
            "--credential-file",
            "/c",
            "--result-bytes",
            "8192",
        ]) else {
            panic!()
        };
        assert_eq!(all.credential_file.as_deref(), Some("/c"));
        assert_eq!((all.result_bytes, all.text), (8_192, true));

        assert_eq!(agent(&["key"]), Ok(Command::AgentKey));
        assert_eq!(agent(&["--help"]), Ok(Command::AgentHelp(None)));
        for (name, _) in COMMANDS {
            if let Some(sub) = name.strip_prefix("agent ") {
                let help = Command::AgentHelp(Some(sub.to_owned()));
                assert_eq!(agent(&[sub, "--help"]), Ok(help));
                assert!(crate::agent::HELP.iter().any(|(n, _)| *n == sub), "{sub}");
            }
        }
        for bad in [
            &[][..],
            &["help"],
            &["member"],
            &["member", "--help"],
            &["send", "text"],
            &["send", "--body", "b"],
            &["send", "--summary", "s"],
            &["inbox", "--file", "f"],
            &["inbox", "--limit"],
            &["ack", "--message-id"],
            &["ack", "--unread-ok", "true"],
            &["read", "--message-id", "a", "--message-id", "b"],
            &["info", "--text", "--text"],
            &["info", "--result-bytes", "1"],
            &["key", "--text"],
            &["key", "--credential-file", "/c"],
        ] {
            let error = agent(bad).unwrap_err();
            let words = ["member", "help", "body", "summary"];
            let repeated = words.iter().find(|w| error.contains(&format!("--{w} ")));
            assert_eq!(repeated, None, "{bad:?}: {error}");
        }
    }

    #[test]
    fn parses_the_spec_forms() {
        assert_eq!(p(&["serve"]).unwrap().command, Command::Serve);
        let i = p(&[
            "--home",
            "/h",
            "principal",
            "create",
            "--kind",
            "driver",
            "--operator",
            "op_x",
        ])
        .unwrap();
        assert_eq!(i.home.as_deref(), Some("/h"));
        assert!(matches!(
            i.command,
            Command::Create {
                kind: PrincipalKind::Driver,
                ..
            }
        ));
        assert!(matches!(
            p(&["principal", "list"]).unwrap().command,
            Command::List
        ));
        for (args, leaked) in [
            (&["principal", "rotate", "--id", "op_x"][..], false),
            (&["principal", "rotate", "--leaked", "--id", "op_x"], true),
            (&["principal", "rotate", "--id", "op_x", "--leaked"], true),
        ] {
            let want = Command::Rotate {
                id: "op_x".into(),
                token_file: None,
                leaked,
            };
            assert_eq!(p(args).unwrap().command, want);
        }
        for (args, leaked) in [
            (&["principal", "revoke", "--id", "op_x"][..], false),
            (&["principal", "revoke", "--leaked", "--id", "op_x"], true),
            (&["principal", "revoke", "--id", "op_x", "--leaked"], true),
        ] {
            let id = "op_x".into();
            assert_eq!(p(args).unwrap().command, Command::Revoke { id, leaked });
        }
        assert_eq!(
            p(&["credential", "show", "--all", "--issuer", "drv_x"])
                .unwrap()
                .command,
            Command::CredentialShow {
                swarm: None,
                issuer: Some("drv_x".into()),
                all: true
            }
        );
        for wrong in [
            &[
                "principal",
                "rotate",
                "--id",
                "op_x",
                "--leaked",
                "--leaked",
            ][..],
            &["principal", "revoke", "--leaked"],
            &["principal", "create", "--kind", "operator", "--leaked"],
            &["principal", "rotate", "--id", "op_x", "--all"],
            &["principal", "list", "--all"],
            &["credential", "show", "--all", "--all"],
            &["credential", "show", "--id", "x"],
            &["credential", "end"],
            &["credential"],
        ] {
            assert!(p(wrong).is_err(), "{wrong:?}");
        }
        assert_eq!(
            p(&[
                "operator",
                "passphrase",
                "change",
                "--new-recovery-code",
                "--id",
                "op_x"
            ])
            .unwrap()
            .command,
            Command::Passphrase {
                action: PassphraseAction::Change {
                    new_recovery_code: true
                },
                id: "op_x".into()
            }
        );
        assert_eq!(
            p(&["operator", "passphrase", "status", "--id", "op_x"])
                .unwrap()
                .command,
            Command::Passphrase {
                action: PassphraseAction::Status,
                id: "op_x".into()
            }
        );
        assert_eq!(
            p(&[
                "operator",
                "approve",
                "--request",
                "/r",
                "--ttl-seconds",
                "60"
            ])
            .unwrap()
            .command,
            Command::Approve {
                expect_digest: None,
                request: "/r".into(),
                receipt: None,
                ttl_seconds: Some("60".into())
            }
        );
        assert_eq!(
            p(&[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--native-mode",
                "off",
                "--operation-id",
                "o",
                "--out",
                "/o"
            ])
            .unwrap()
            .command,
            Command::Prepare {
                swarm: "s".into(),
                native_mode: "off".into(),
                operation_id: "o".into(),
                out: "/o".into(),
            }
        );
        assert_eq!(
            p(&["swarm", "downgrade", "--request", "/r", "--receipt", "/c"])
                .unwrap()
                .command,
            Command::Downgrade {
                request: "/r".into(),
                receipt: "/c".into()
            }
        );
        assert_eq!(
            p(&["swarm", "adopt", "--operator", "op_x", "--swarm", "swarm_x"])
                .unwrap()
                .command,
            Command::Adopt {
                operator: "op_x".into(),
                swarm: "swarm_x".into()
            }
        );
        assert_eq!(
            p(&["swarm", "show", "--swarm", "swarm_x"]).unwrap().command,
            Command::Show {
                swarm: "swarm_x".into()
            }
        );
        assert_eq!(
            p(&["swarm", "receipt", "show", "--receipt-id", "hbk_x"])
                .unwrap()
                .command,
            Command::ReceiptShow {
                receipt_id: "hbk_x".into()
            }
        );
        assert_eq!(
            p(&[
                "swarm",
                "receipt",
                "consume",
                "--receipt-id",
                "hbk_x",
                "--swarm",
                "swarm_x",
                "--operation-id",
                "op-1",
                "--digest",
                "sha256:00",
                "--consumer-operation-id",
                "c-1"
            ])
            .unwrap()
            .command,
            Command::ReceiptConsume {
                receipt_id: "hbk_x".into(),
                swarm: "swarm_x".into(),
                operation_id: "op-1".into(),
                digest: "sha256:00".into(),
                consumer_operation_id: "c-1".into()
            }
        );
    }

    #[test]
    fn rejects_malformed_arguments() {
        for bad in [
            &["serve", "--home", "/h"][..],
            &["--home"],
            &["--home=/h", "serve"],
            &[
                "principal",
                "create",
                "--kind",
                "operator",
                "--kind",
                "operator",
            ],
            &["principal", "create", "--kind"],
            &["principal", "create", "--kind", "driver"],
            &["principal", "create", "--kind", "observer"],
            &["principal", "revoke"],
            &["principal", "list", "--x", "1"],
            &["status", "extra"],
            &[],
            &["operator"],
            &["operator", "passphrase"],
            &["operator", "passphrase", "set"],
            &[
                "operator",
                "passphrase",
                "set",
                "--id",
                "op",
                "--new-recovery-code",
            ],
            &[
                "operator",
                "passphrase",
                "change",
                "--id",
                "op",
                "--new-recovery-code",
                "--new-recovery-code",
            ],
            &["operator", "passphrase", "remove", "--id", "op"],
            &["operator", "approve"],
            &[
                "operator",
                "approve",
                "--request",
                "/r",
                "--new-recovery-code",
            ],
            &[
                "operator",
                "approve",
                "--request",
                "/r",
                "--passphrase",
                "x",
            ],
            &["principal", "list", "--new-recovery-code"],
            &["swarm"],
            &["swarm", "upgrade"],
            &["swarm", "adopt", "--operator", "op_x"],
            &["swarm", "adopt", "--swarm", "swarm_x"],
            &[
                "swarm",
                "adopt",
                "--operator",
                "op_x",
                "--swarm",
                "swarm_x",
                "--request",
                "/r",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--native-mode",
                "off",
                "--operation-id",
                "o",
                "--out",
                "/o",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--operation-id",
                "o",
                "--out",
                "/o",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--native-mode",
                "off",
                "--out",
                "/o",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--native-mode",
                "off",
                "--operation-id",
                "o",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--native-mode",
                "off",
                "--operation-id",
                "o",
                "--out",
                "/o",
                "--out",
                "/p",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--swarm",
                "s",
                "--native-mode",
                "off",
                "--operation-id",
                "o",
                "--out",
                "/o",
                "--request",
                "/r",
            ],
            &[
                "swarm",
                "downgrade",
                "prepare",
                "--request",
                "/r",
                "--receipt",
                "/c",
            ],
            &["swarm", "downgrade", "--request", "/r"],
            &["swarm", "downgrade", "--receipt", "/c"],
            &[
                "swarm",
                "downgrade",
                "--request",
                "/r",
                "--receipt",
                "/c",
                "--ttl-seconds",
                "1",
            ],
            &["swarm", "receipt"],
            &["swarm", "receipt", "delete", "--receipt-id", "x"],
            &["swarm", "receipt", "show"],
            &["swarm", "show"],
            &["swarm", "show", "--swarm"],
            &["swarm", "show", "--receipt-id", "hbk_x"],
            &["swarm", "show", "--swarm", "x", "--swarm", "y"],
            &["swarm", "receipt", "show", "--swarm", "x"],
            &["swarm", "receipt", "consume", "--receipt-id", "x"],
            &["swarm", "downgrade", "--new-recovery-code"],
        ] {
            assert!(p(bad).is_err(), "{bad:?}");
        }
    }

    /// SPEC §12.3: `list` asks the kernel and needs a token file, `show` reads the ledger. Nobody
    /// who forgets the token file gets the other one.
    #[test]
    fn list_asks_the_kernel_and_show_reads_the_ledger() {
        let swarm = "swarm_0123456789ABCDEFGHJKMNPQRS";
        // `/name` is not an absolute path on Windows.
        let file = if cfg!(windows) { r"C:\op" } else { "/op" };
        let list = |command: &str, more: &[&str]| {
            let words = [command, "list", "--token-file", file, "--swarm", swarm];
            p(&[&words, more].concat()).map(|i| i.command)
        };
        let show = |command: &str, more: &[&str]| {
            p(&[&[command, "show"], more].concat()).map(|i| i.command)
        };
        let read = |command: Result<Command, String>| match command {
            Ok(Command::OperatorRead(call)) => call,
            other => panic!("{other:?}"),
        };
        let call = read(list(
            "audit",
            &["--limit", "200", "--cursor", "AAAA", "--text"],
        ));
        assert!(call.text && call.token_file == std::path::Path::new(file));
        let OperatorRead::Audit(params) = call.read else {
            panic!("audit");
        };
        assert_eq!(params.limit, Some(200));
        assert!(params.cursor.is_some());
        for both in [["--text", "--all"], ["--all", "--text"]] {
            let call = read(list("credential", &both));
            assert!(call.text && matches!(call.read, OperatorRead::Credentials(_, true)));
        }
        let call = read(list("credential", &[]));
        assert!(!call.text && matches!(call.read, OperatorRead::Credentials(_, false)));
        let audit = |swarm, limit, before| {
            Ok(Command::AuditShow {
                swarm,
                limit,
                before,
            })
        };
        assert_eq!(show("audit", &[]), audit(None, 50, None));
        let all = ["--swarm", swarm, "--limit", "1000", "--before", "1"];
        assert_eq!(
            show("audit", &all),
            audit(Some(swarm.parse().unwrap()), 1_000, Some(1))
        );
        for (command, more) in [
            ("audit", &["--before", "7"][..]),
            ("audit", &["--all"]),
            ("audit", &["--limit", "0"]),
            ("audit", &["--limit", "201"]),
            ("audit", &["--cursor", "not a cursor"]),
            ("audit", &["--text", "--text"]),
            ("credential", &["--issuer", "drv_x"]),
            ("credential", &["--limit", "5"]),
            ("credential", &["--cursor", "AAAA"]),
            ("credential", &["--all", "--text", "--all"]),
        ] {
            assert!(list(command, more).is_err(), "{command} {more:?}");
        }
        for (command, more) in [
            ("audit", &["--text"][..]),
            ("audit", &["--token-file", file]),
            ("audit", &["--cursor", "AAAA"]),
            ("audit", &["--limit", "0"]),
            ("audit", &["--limit", "1001"]),
            ("audit", &["--before", "x"]),
            ("audit", &["--before", "0"]),
            ("audit", &["--before", "-1"]),
            ("audit", &["--swarm", "x"]),
            ("audit", &["--all"]),
            ("credential", &["--text"]),
            ("credential", &["--token-file", file]),
            ("credential", &["--cursor", "AAAA"]),
            ("credential", &["--limit", "5"]),
        ] {
            assert!(show(command, more).is_err(), "{command} {more:?}");
        }
        for command in ["audit", "credential"] {
            for words in [
                &["--swarm", swarm][..],
                &[],
                &["--token-file", file],
                &["--token-file", "op", "--swarm", swarm],
            ] {
                let given = p(&[&[command, "list"], words].concat());
                assert!(given.is_err(), "{command} {words:?}");
            }
        }
    }

    /// Every name in the list is a command. That every command is in the list needs no
    /// test: `parse` refuses the others.
    #[test]
    fn the_list_has_only_commands() {
        for (name, _) in COMMANDS {
            let words: Vec<&str> = name.split(' ').collect();
            let unknown = p(&words).err().filter(|e| e.starts_with("unknown"));
            assert_eq!(unknown, None, "{name}");
        }
        for name in [
            "principals",
            "principal",
            "swarm receipt",
            "operator status",
        ] {
            assert!(p(&name.split(' ').collect::<Vec<_>>()).is_err(), "{name}");
        }
    }

    #[test]
    fn operator_commands_cover_the_methods_in_the_schemas() {
        use std::collections::BTreeSet;

        use swarm_kernel_proto::envelope::Method;

        let swarm = "swarm_0123456789ABCDEFGHJKMNPQRS";
        let member = "worker";
        let cases: &[(&str, &[&str], Method)] = &[
            ("approvals list", &[], Method::ApprovalList),
            ("audit list", &["--swarm", swarm], Method::AuditList),
            (
                "credential list",
                &["--swarm", swarm, "--all"],
                Method::CredentialList,
            ),
            (
                "swarm create",
                &["--file", "/definition"],
                Method::SwarmCreate,
            ),
            ("swarm list", &[], Method::SwarmList),
            ("swarm status", &["--swarm", swarm], Method::SwarmStatus),
            ("swarm stop", &["--swarm", swarm], Method::MemberTerminate),
            ("policy get", &["--swarm", swarm], Method::PolicyGet),
            (
                "policy commit",
                &["--swarm", swarm, "--file", "/policy"],
                Method::PolicyCommit,
            ),
            (
                "credential issue",
                &["--swarm", swarm, "--member", member, "--out", "/key"],
                Method::SessionCredentialIssue,
            ),
            (
                "credential revoke",
                &["--swarm", swarm, "--member", member],
                Method::SessionCredentialRevoke,
            ),
            (
                "session open",
                &["--swarm", swarm, "--member", member, "--out", "/key"],
                Method::SessionOpen,
            ),
            (
                "session end",
                &["--swarm", swarm, "--member", member],
                Method::SessionEnd,
            ),
            ("member list", &["--swarm", swarm], Method::LineageGet),
            (
                "member proposals",
                &["--swarm", swarm],
                Method::MemberProposals,
            ),
            (
                "member approve",
                &["--request", "/request"],
                Method::MemberApprove,
            ),
            (
                "member reject",
                &[
                    "--swarm",
                    swarm,
                    "--proposal",
                    "prop_0123456789ABCDEFGHJKMNPQRS",
                ],
                Method::MemberReject,
            ),
            (
                "member remove",
                &["--swarm", swarm, "--member", member],
                Method::MemberTerminate,
            ),
            (
                "member reset",
                &["--swarm", swarm, "--member", member],
                Method::MemberReset,
            ),
            (
                "member release",
                &["--swarm", swarm, "--member", member],
                Method::MemberRelease,
            ),
            ("intent list", &["--swarm", swarm], Method::IntentList),
            (
                "intent retry",
                &["--request", "/request"],
                Method::IntentResolve,
            ),
            (
                "intent abandon",
                &["--request", "/request"],
                Method::IntentResolve,
            ),
            (
                "delivery cancel",
                &[
                    "--swarm",
                    swarm,
                    "--delivery",
                    "dlv_0123456789ABCDEFGHJKMNPQRS",
                ],
                Method::DeliveryResolve,
            ),
            (
                "delivery requeue",
                &["--request", "/request"],
                Method::DeliveryResolve,
            ),
            (
                "delivery abandon",
                &["--request", "/request"],
                Method::DeliveryResolve,
            ),
            ("message list", &["--swarm", swarm], Method::MessageList),
            (
                "message get",
                &[
                    "--swarm",
                    swarm,
                    "--message-id",
                    "node_0123456789ABCDEFGHJKMNPQRS:1",
                ],
                Method::MessageGet,
            ),
        ];
        // `/name` is not an absolute path on Windows.
        let absolute = |word: &str| match word.strip_prefix('/') {
            Some(name) if cfg!(windows) => format!(r"C:\{name}"),
            _ => word.to_owned(),
        };
        let mut commands = BTreeSet::new();
        for (name, options, expected) in cases {
            let words = name.split_whitespace().chain(options.iter().copied());
            let args: Vec<_> = words
                .chain(["--token-file", "/operator", "--text"])
                .map(absolute)
                .collect();
            let args: Vec<_> = args.iter().map(String::as_str).collect();
            let actual = match p(&args).unwrap_or_else(|e| panic!("{name}: {e}")).command {
                Command::OperatorRead(call) => call.read.method(),
                Command::OnlineOperator(call) => match call.action {
                    OperatorAction::Change(change) => change.method(),
                    OperatorAction::PolicyGet { .. } => Method::PolicyGet,
                    OperatorAction::RevokeCredential(_) | OperatorAction::RevokeMember(_) => {
                        Method::SessionCredentialRevoke
                    }
                    OperatorAction::RejectProposal(_) => Method::MemberReject,
                },
                Command::GatedOperator(call) => crate::gated_operator::method(&call.target),
                Command::ApprovalsList { .. } => Method::ApprovalList,
                other => panic!("{name} does not call an operator method: {other:?}"),
            };
            assert_eq!(actual, *expected, "{name}");
            commands.insert(actual.as_str().to_owned());
        }

        // The connection handles hello/auth. Operation lookup is a recovery primitive.
        // The extension manages its own operator surface, outside the core CLI.
        let internal = ["hello", "auth", "operation.lookup"];
        let can_call =
            |method: Method| method.allowed(swarm_kernel_proto::handshake::ClientRole::Operator);
        let mut schema_methods = BTreeSet::new();
        let schema_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../protocol/schema");
        for file in std::fs::read_dir(schema_dir).unwrap() {
            let path = file.unwrap().path();
            if path.file_stem().is_some_and(|name| name == "events")
                || path.extension().is_none_or(|suffix| suffix != "json")
            {
                continue;
            }
            let schema: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let Some(definitions) = schema["$defs"].as_object() else {
                continue;
            };
            for name in definitions
                .keys()
                .filter_map(|name| name.strip_suffix(".params"))
            {
                let method = Method::ALL
                    .iter()
                    .copied()
                    .find(|m| m.as_str() == name)
                    .unwrap_or_else(|| panic!("schema method {name} has no runtime method"));
                // Earlier schemas define params without x-methods role metadata.
                let operator = can_call(method);
                if let Some(roles) = schema["x-methods"][name]["roles"].as_array() {
                    assert_eq!(roles.contains(&json!("operator")), operator, "{name}");
                }
                if operator && !method.is_extension() && !internal.contains(&name) {
                    schema_methods.insert(name.to_owned());
                }
            }
        }
        assert_eq!(commands, schema_methods);
    }
}
