//! `swarm-kernel` (SPEC §12): serves the kernel protocol on a local socket and
//! administers principals. Output is one JSON object on stdout; diagnostics go to
//! stderr; the exit status is 0 on success.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};
use swarm_kernel_core::traits::{
    DamageStore as _, FaultInjector, NoFaults, PrincipalRef, Revocation, StoreError,
    StoredPrincipal, StoredPrincipals,
};
use swarm_kernel_server::auth::{self, AdminError};
use swarm_kernel_server::{Config, Service};
use swarm_kernel_store::{Holder, NobodysLeft, OpenError, Shown, SqliteStore};

use swarm_kernel_client::{mcp, tools::Tools};

use swarm_kernel::agent;
use swarm_kernel::cli::{self, Command, Invocation, PassphraseAction};
use swarm_kernel::gated_operator::{self, LocalApproval};
use swarm_kernel::home::{self, LockState};
#[cfg(unix)]
use swarm_kernel::{config, log};
use swarm_kernel::{leaked, operator, sessions, summary, terminal};
use swarm_kernel::{os, reading};
use swarm_kernel_core::credential::Leaked;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, OperatorId};
use swarm_kernel_core::operator::GrantId;
use swarm_kernel_core::shown::EventPage;
use swarm_kernel_core::traits::PrincipalStore;
use swarm_kernel_proto::SUPPORTED_VERSIONS;
use swarm_kernel_proto::envelope::parse_params;
use swarm_kernel_proto::text::Digest;

/// The protocol versions this kernel offers (SPEC §5).
fn protocol_versions() -> Vec<String> {
    SUPPORTED_VERSIONS.iter().map(ToString::to_string).collect()
}

fn main() -> ExitCode {
    let invocation = match cli::arguments().and_then(|args| cli::parse(&args)) {
        Ok(i) => i,
        Err(e) => {
            complain(&e);
            return ExitCode::from(2);
        }
    };
    let invocation = match invocation {
        // Its exit code says more than the others (SPEC §12.8).
        Invocation {
            home,
            command: Command::Agent(call),
        } => {
            return agent::run(home.as_deref(), call).unwrap_or_else(|e| {
                complain(&e);
                ExitCode::from(2)
            });
        }
        Invocation {
            home,
            command: Command::OnlineOperator(call),
        } => return swarm_kernel::online_operator::run(home.as_deref(), call),
        Invocation {
            home,
            command: Command::OperatorRead(call),
        } => return swarm_kernel::operator_read::run(home.as_deref(), call),
        Invocation {
            home,
            command:
                Command::ApprovalsList {
                    token_file,
                    swarm,
                    text,
                },
        } => return swarm_kernel::approvals_list::run(home.as_deref(), &token_file, swarm, text),
        Invocation {
            home,
            command: Command::GatedOperator(call),
        } => return gated_operator::run(home.as_deref(), call, &LocalLedger),
        other => other,
    };
    match run(invocation) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            complain(&e);
            ExitCode::from(1)
        }
    }
}

/// Prints a message on stderr. It may hold text that somebody else chose, such as a
/// request file's, so nothing in it acts on the terminal. `eprintln!` would panic, and
/// change the exit status, if stderr were unwritable.
fn complain(text: &str) {
    let _ = writeln!(
        std::io::stderr(),
        "swarm-kernel: {}",
        operator::message(text)
    );
}

/// Says what the log says is over of the rows that `named` name, as the start of a kernel does
/// (SPEC §15.11 "The start compares the rows with the log"). It explains a refusal, and tells
/// whoever goes on what the ledger is worth.
fn say_what_is_over(store: &mut SqliteStore, named: &[&str]) {
    for note in store.take_start_notes() {
        if named.iter().any(|n| note.contains(n)) {
            complain(&note);
        }
    }
}

/// Prints one JSON object on stdout.
fn emit(value: &Value) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{value}")
        .and_then(|()| out.flush())
        .map_err(|_| "cannot write to stdout".to_owned())
}

fn run(inv: Invocation) -> Result<(), String> {
    match inv.command {
        Command::Version => emit(&json!({
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_versions": protocol_versions(),
        })),
        Command::Status => status(&home::resolve(inv.home.as_deref())?),
        Command::Mcp {
            credential_file,
            result_bytes,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            let options = swarm_kernel_client::agent::Options::new(home, credential_file);
            let tools = Tools::new(options, result_bytes);
            let input = std::io::BufReader::new(std::io::stdin());
            mcp::serve(input, &mut std::io::stdout().lock(), tools)
                .map_err(|_| "cannot answer on stdout".to_owned())
        }
        Command::GatedOperator(_)
        | Command::OnlineOperator(_)
        | Command::OperatorRead(_)
        | Command::Agent(_)
        | Command::ApprovalsList { .. } => Err("this command runs elsewhere".into()),
        Command::AgentKey => agent::new_key(),
        Command::AgentHelp(command) => agent::help(command.as_deref()),
        Command::Serve => serve(&home::resolve(inv.home.as_deref())?),
        Command::List => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let (store, _lock) = open_beside_damage(&home)?.map_err(opening)?;
            let list = auth::list_principals(&store).map_err(admin)?;
            emit(&principals_shown(&list))
        }
        Command::Revoke { id, leaked } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let id = parse_principal(&id)?;
            let (store, lock) =
                open_ledger(&home, SqliteStore::open_to_revoke)?.map_err(|e| match e {
                    OpenError::Corrupt
                    | OpenError::OtherSchema
                    | OpenError::NobodysPassphrase
                    | OpenError::DamagedUpgrade(_) => not_revoked(&e, &name(&id)),
                    e @ (OpenError::Incompatible(_) | OpenError::WrongNumber(_)) => format!(
                        "{}. {} is not revoked and nothing was recorded",
                        opening(e),
                        name(&id)
                    ),
                    e => opening(e),
                })?;
            // Through the service, so every session a revoked driver owns ends in the
            // revocation's transaction (SPEC §15.4 "Revoking a driver principal").
            // While the kernel runs, its timer ends the attachments in memory.
            // Without the start scan: no damaged delivery or Swarm stops a revocation
            // (SPEC §15.4 "Damaged records").
            let mut service = local_service(store);
            let (done, _) = service.revoke_principal(&id).map_err(|e| match e {
                KernelError::NotFound => NOBODY_TO_REVOKE.to_owned(),
                KernelError::Conflict(_) => {
                    "the store refused the change: a session changed meanwhile; try again"
                        .to_owned()
                }
                _ => format!("the store refused the change ({})", e.code().as_str()),
            })?;
            let mut out = serde_json::Map::new();
            out.insert("principal_id".into(), json!(name(&id)));
            out.insert("revoked".into(), json!(true));
            out.insert("orphaned_swarm_count".into(), json!(done.orphaned_count));
            let orphaned = done.orphaned.iter().map(ToString::to_string);
            out.insert("orphaned_swarms".into(), orphaned.collect());
            let nobodys = match &id {
                PrincipalRef::Operator(op) => nobodys_left(service.store(), op),
                _ => None,
            };
            // The revocation is committed. What it left ends in a transaction of its own, on a
            // ledger that a kernel could rely on: damage that stops it must not keep the token
            // alive. The next run does what this one could not.
            drop(service);
            drop(lock);
            let ended = leaked.then(|| end_leaked(&home, &id));
            if let Some(Ok(l)) = &ended {
                out.extend(leaked::fields(&id, l));
            }
            // Failing to print is not failing to revoke (SPEC §12.3). `eprintln!` would panic
            // if stderr were unwritable too.
            if let Err(e) = emit(&Value::Object(out)) {
                complain(&format!("{} is revoked, but {e}", name(&id)));
            }
            for swarm in &done.unsettled {
                complain(&format!(
                    "the records of {swarm} are damaged. The sessions there have ended, but \
                     their open deliveries and lifecycle intents were not settled."
                ));
            }
            if done.unsettled_unnamed > 0 {
                complain(&format!(
                    "{} ended session(s) belong to a Swarm that cannot be read. Their open \
                     deliveries and lifecycle intents were not settled.",
                    done.unsettled_unnamed
                ));
            }
            if done.incomplete {
                complain(
                    "some stored principals or scopes cannot be read, so the orphaned Swarms \
                     listed may be incomplete.",
                );
            }
            for text in left_text(&id, &done).into_iter().chain(nobodys) {
                complain(&text);
            }
            // The way back, for the human who just did this (SPEC §12.2, §12.6).
            if done.orphaned_count > 0 {
                complain(&format!(
                    "{} Swarm(s) now have no operator and cannot be changed, switched or \
                     downgraded. To give one to another operator, stop the kernel and run: \
                     swarm-kernel swarm adopt --operator <op_id> --swarm <swarm_id>",
                    done.orphaned_count
                ));
            }
            match ended {
                Some(Ok(l)) => {
                    for line in leaked::advice_revoked(&id, &l) {
                        complain(&line);
                    }
                    Ok(())
                }
                Some(Err(e)) => Err(format!("{e}. {}", leaked::not_ended(&id))),
                None => {
                    if let PrincipalRef::Driver(_) = &id {
                        complain(&leaked::goes_on(&id));
                    }
                    Ok(())
                }
            }
        }
        Command::Create {
            kind,
            operator,
            token_file,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::ensure_dir(&home)?;
            home::check_home(&home)?;
            let operator = operator
                .map(|o| {
                    o.parse()
                        .map_err(|_| "--operator is not an operator ID".to_owned())
                })
                .transpose()?;
            let (mut store, _lock) = open_store(&home)?;
            let (id, token) = auth::new_principal(&os::OsRandom, kind).map_err(admin)?;
            deliver(token_file.as_deref(), &id, &token, |t| {
                auth::commit_principal(&mut store, id, operator, t, os::now())?;
                Ok(serde_json::Map::new())
            })
            .map_err(|e| {
                // stdout failed after the commit: the principal must not stay usable.
                if e == STDOUT_FAILED {
                    let _ = auth::revoke_principal(&mut store, &id, os::now());
                }
                e
            })
        }
        Command::Passphrase { action, id } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let op: OperatorId = id
                .parse()
                .map_err(|_| "--id is not an operator ID".to_owned())?;
            if action == PassphraseAction::Status {
                let (mut store, _lock) = open_store(&home)?;
                say_what_is_over(&mut store, &[&id]);
                return emit(&operator::status(&store, &op, os::now())?);
            }
            // The terminal first: no secret input means nothing else happens.
            let mut tty = terminal::open().map_err(|e| e.to_string())?;
            let (mut store, _lock) = open_store(&home)?;
            say_what_is_over(&mut store, &[&id]);
            let out = match action {
                PassphraseAction::Set => {
                    operator::set(&mut store, &mut tty, &os::OsRandom, &op, os::now())
                }
                PassphraseAction::Change { new_recovery_code } => operator::change(
                    &mut store,
                    &mut tty,
                    &os::OsRandom,
                    &op,
                    new_recovery_code,
                    &os::now,
                ),
                PassphraseAction::Recover => {
                    operator::recover(&mut store, &mut tty, &os::OsRandom, &op, &os::now)
                }
                PassphraseAction::Status => return Err("unreachable".into()),
            }?;
            emit(&out)
        }
        Command::Approve {
            request,
            expect_digest,
            receipt,
            ttl_seconds,
        } => approve(
            &home::resolve(inv.home.as_deref())?,
            &request,
            expect_digest,
            receipt,
            ttl_seconds,
        ),
        Command::Downgrade { request, receipt } => {
            downgrade(&home::resolve(inv.home.as_deref())?, &request, &receipt)
        }
        Command::Prepare {
            swarm,
            native_mode,
            operation_id,
            out,
        } => prepare(
            &home::resolve(inv.home.as_deref())?,
            &swarm,
            &native_mode,
            &operation_id,
            out,
        ),
        Command::Adopt { operator, swarm } => {
            adopt(&home::resolve(inv.home.as_deref())?, &operator, &swarm)
        }
        Command::Show { swarm } => {
            reading::swarm_show(inv.home.as_deref(), &swarm, &mut std::io::stdout().lock())
                .map_err(|e| e.to_string())
        }
        Command::ReceiptShow { receipt_id } => reading::receipt_show(
            inv.home.as_deref(),
            &receipt_id,
            &mut std::io::stdout().lock(),
        )
        .map_err(|e| e.to_string()),
        Command::ReceiptConsume {
            receipt_id,
            swarm,
            operation_id,
            digest,
            consumer_operation_id,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let id = receipt_id
                .parse()
                .map_err(|_| "--receipt-id is not a hand-back ID".to_owned())?;
            let swarm = swarm
                .parse()
                .map_err(|_| "--swarm is not a Swarm ID".to_owned())?;
            let operation_id = operation_id
                .parse()
                .map_err(|_| "--operation-id is not an operation ID".to_owned())?;
            let consumer = consumer_operation_id
                .parse()
                .map_err(|_| "--consumer-operation-id is not an operation ID".to_owned())?;
            let digest = swarm_kernel_proto::text::Digest::try_from(digest)
                .map_err(|_| "--digest is not a sha256 digest".to_owned())?;
            // Beside a running `serve` the store opens without migrating; the consume
            // is one store transaction (SPEC §12.5, ruling #1504 item 11).
            let (mut store, _lock) = open_store(&home)?;
            say_what_is_over(&mut store, &[&receipt_id]);
            let mut service = local_service(store);
            let record = service
                .handback_consume_local(&id, &swarm, &operation_id, &digest, &consumer)
                .map_err(|e| swarm_kernel::downgrade::kernel_err(&e))?;
            emit(&serde_json::to_value(record).map_err(|_| "cannot encode the record")?)
        }
        Command::AuditShow {
            swarm,
            limit,
            before,
        } => {
            let page = EventPage {
                swarm,
                before,
                limit,
                detail: None,
            };
            reading::audit_show(inv.home.as_deref(), &page, &mut std::io::stdout().lock())
                .map_err(|e| e.to_string())
        }
        Command::CredentialShow { swarm, issuer, all } => {
            credentials(&home::resolve(inv.home.as_deref())?, swarm, issuer, all)
        }
        Command::Sessions { swarm } => sessions(&home::resolve(inv.home.as_deref())?, &swarm),
        Command::AcceptSessions {
            operator,
            swarm,
            members,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            accept_sessions(&home, &operator, &swarm, members)
        }
        Command::Rotate {
            id,
            token_file,
            leaked,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::ensure_dir(&home)?;
            home::check_home(&home)?;
            let id = parse_principal(&id)?;
            let (mut store, _lock) = open_ledger(&home, opened_for(&id))?.map_err(|e| {
                let nobodys = matches!(e, OpenError::NobodysPassphrase);
                let text = opening(e);
                if leaked && nobodys {
                    format!("{text}. {}", leaked::not_done(&id))
                } else {
                    text
                }
            })?;
            store.take_damage();
            // The next start would refuse the new token (SPEC §15.11).
            if store.revoked_in_log(&id) {
                return Err(format!(
                    "corrupt_store: the log says that {id} was revoked, so it gets no new token. \
                     Its stored row is older. To correct the row, run: \
                     swarm-kernel principal revoke --id {id}"
                ));
            }
            // Before a token file is written; the rotation reads the row again.
            let known = store.principal(&id).map_err(|e| needed(&store, e.into()))?;
            if leaked && known.as_ref().is_some_and(|p| p.revoked) {
                return Err(leaked::revoked_already(&id));
            }
            let works = known.is_some();
            let token = auth::fresh_token(&os::OsRandom).map_err(admin)?;
            let mut rotated = false;
            let mut ended = None;
            let done = deliver(token_file.as_deref(), &id, &token, |t| {
                let more = if leaked {
                    let l = auth::commit_leaked(&mut store, &os::OsRandom, &id, t, os::now())?;
                    let fields = leaked::fields(&id, &l);
                    ended = Some(l);
                    fields
                } else {
                    auth::commit_rotation(&mut store, &id, t, os::now())?;
                    serde_json::Map::new()
                };
                rotated = true;
                Ok(more)
            });
            if let (true, false, true, Err(e)) = (leaked, rotated, works, &done) {
                return Err(format!("{e}. {}", leaked::not_done(&id)));
            }
            if let Some(ended) = &ended {
                for line in leaked::advice(&id, ended) {
                    complain(&line);
                }
                // The change is committed, whatever became of the output.
                match &done {
                    Err(e) if e == STDOUT_FAILED => complain(
                        "The change stands and the old token is dead. Only the new token is lost. \
                         Rotate again WITHOUT --leaked: with it, the sessions that you accept \
                         until then are suspended again",
                    ),
                    Err(_) => complain(
                        "The change stands and the old token is dead. The new token is in the token \
                         file",
                    ),
                    Ok(()) => {}
                }
            }
            if let (true, PrincipalRef::Operator(op)) = (rotated, &id) {
                let _ = writeln!(
                    std::io::stderr(),
                    "swarm-kernel: {op} has no passphrase now. Until it has one, its requests on \
                     native Swarms that were never switched need no approval. To set one, run: \
                     swarm-kernel operator passphrase set --id {op}"
                );
                if let Some(text) = nobodys_left(&store, op) {
                    complain(&text);
                }
            }
            done
        }
    }
}

/// How the ledger is opened to rotate `id`, or to end what its stolen token left.
fn opened_for(id: &PrincipalRef) -> Open {
    match id {
        PrincipalRef::Operator(_) => SqliteStore::open_to_rotate,
        _ => SqliteStore::open_beside_damage,
    }
}

/// The second half of `principal revoke --leaked` (SPEC §12.2): `id` is revoked already.
fn end_leaked(home: &Path, id: &PrincipalRef) -> Result<Leaked, String> {
    let (mut store, _lock) = open_ledger(home, opened_for(id))?.map_err(opening)?;
    store.take_damage();
    let done = auth::end_leaked(&mut store, &os::OsRandom, id, os::now());
    done.map_err(|e| needed(&store, e))
}

/// `operator approve` (SPEC §12.4): steps 1–2 here, 3–7 in [`operator::approve`].
fn approve(
    home: &Path,
    request_path: &Path,
    expect_digest: Option<Digest>,
    receipt: Option<std::path::PathBuf>,
    ttl_seconds: Option<String>,
) -> Result<(), String> {
    home::check_home(home)?;
    let bytes = home::read_private_file(request_path, operator::MAX_REQUEST_BYTES)?;
    let request = operator::parse_request(&bytes)?;
    if expect_digest.is_some_and(|expected| expected != Digest::sha256(&request.digest)) {
        return Err(
            "request_digest_mismatch: the file does not match the digest printed by --prepare"
                .into(),
        );
    }
    let receipt = match (receipt, &request.receipt) {
        (Some(flag), Some(file)) if flag != *file => {
            return Err("--receipt differs from the request file's receipt".into());
        }
        (Some(path), _) => Some(path),
        (None, path) => path.clone(),
    };
    let receipt = receipt
        .map(std::path::absolute)
        .transpose()
        .map_err(|_| "cannot resolve the receipt path")?;
    let ttl = operator::ttl_ms(ttl_seconds.as_deref())?;
    let out = issue_approval(home, &request, receipt.as_deref(), ttl, None)?;
    emit(&out)
}

struct LocalLedger;

impl LocalApproval for LocalLedger {
    fn issue(
        &self,
        home: &Path,
        request: &operator::Request,
        instance: KernelInstanceId,
    ) -> Result<GrantId, String> {
        let reply = issue_approval(
            home,
            request,
            None,
            gated_operator::INLINE_GRANT_TTL_MS,
            Some(instance),
        )?;
        reply
            .get("grant_id")
            .and_then(Value::as_str)
            .and_then(GrantId::parse)
            .ok_or_else(|| "the stored approval has no readable grant ID".to_owned())
    }

    fn withdraw(&self, home: &Path, grant: &GrantId) -> Result<bool, String> {
        let (mut store, _lock) = open_beside_damage(home)?.map_err(opening)?;
        store
            .withdraw_unused_grant(grant, os::now())
            .map_err(|_| "the unused approval could not be withdrawn".to_owned())
    }
}

fn issue_approval(
    home: &Path,
    request: &operator::Request,
    receipt: Option<&Path>,
    ttl: u64,
    expected: Option<KernelInstanceId>,
) -> Result<Value, String> {
    home::check_home(home)?;
    // Step 2: a running kernel, whose instance the grant is bound to.
    if !home::running(home)? {
        return Err("kernel_not_running: start `swarm-kernel serve` first".into());
    }
    let instance = home::read_discovery(home)
        .filter(|d| d.get("format").and_then(Value::as_u64) == Some(1))
        .and_then(|d| {
            d.get("kernel_instance_id")
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
        })
        .ok_or("kernel_not_running: no valid discovery file")?;
    if expected.is_some_and(|id| id != instance) {
        return Err("kernel_not_running: the kernel instance changed before approval".into());
    }
    let (store, _lock) = open_beside_damage(home)?.map_err(opening)?;
    let mut service = local_service(store);
    let params = parse_params(request.method, request.params.clone())
        .map_err(|e| format!("request file: params: {e}"))?;
    let named = service.damaged_swarm_named(&params).map_err(|e| {
        format!(
            "{}: the record that the request names cannot be read",
            e.code()
        )
    })?;
    if let Some(swarm) = named {
        return Err(format!(
            "corrupt_store: records of {swarm} are damaged, so the kernel does not serve it and \
             would refuse the approved request. Repair the ledger while the kernel is stopped"
        ));
    }
    let mut tty = terminal::open().map_err(|e| e.to_string())?;
    service.store_mut().take_damage();
    let shown = service
        .store()
        .at_one_commit(|| operator::approval(&service, request))
        .unwrap_or_else(|e| Err(format!("the ledger cannot be read: {e}")));
    let store = service.store_mut();
    let with_tables = |store: &SqliteStore, e: String| match damaged_rows(store) {
        Some(tables) => format!("{e} ({tables})"),
        None => e,
    };
    let shown = shown.map_err(|e| with_tables(store, e))?;
    let fresh = NodeId::generate(&os::OsRandom).map_err(|_| "the randomness source failed")?;
    let node = store
        .node_id(fresh)
        .map_err(|_| "cannot read the node identity")?;
    let kernel = operator::Kernel { node, instance };
    let approved = operator::approve(
        store,
        &mut tty,
        &os::OsRandom,
        request,
        &shown,
        receipt,
        ttl,
        kernel,
        &os::now,
        &mut |path, body| home::write_receipt_file(path, body).map(drop),
    );
    approved.map_err(|e| with_tables(store, e))
}

/// Names the tables of the damaged rows that a command met (SPEC §12.3).
fn damaged_rows(store: &SqliteStore) -> Option<String> {
    let tables = store.damaged_tables();
    (!tables.is_empty()).then(|| {
        format!(
            "damaged row in the table {} of the ledger; repair it while the kernel is stopped",
            tables.join(" or ")
        )
    })
}

/// `principal list` (SPEC §12.3).
fn principals_shown(list: &StoredPrincipals) -> Value {
    let items = list.principals.iter().map(|p| match p {
        StoredPrincipal::Record { record: p, damaged } => {
            let mut o = json!({
                "principal_id": name(&p.id),
                "kind": kind(&p.id),
                "scopes": p.scopes.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "revoked": p.revoked,
                "credential_epoch": p.epoch,
            });
            if let Some(obj) = o.as_object_mut() {
                if let Some(op) = p.operator {
                    obj.insert("operator".into(), json!(op.to_string()));
                }
                if *damaged {
                    obj.insert("damaged".into(), json!(true));
                }
            }
            o
        }
        StoredPrincipal::Damaged(id) => json!({"principal_id": name(id), "damaged": true}),
    });
    let mut out = json!({ "principals": items.collect::<Vec<Value>>() });
    if let (Some(obj), 1..) = (out.as_object_mut(), list.unreadable) {
        obj.insert("unreadable".into(), json!(list.unreadable));
    }
    out
}

/// The refusal of a command that could not read what it needs.
fn needed(store: &SqliteStore, e: AdminError) -> String {
    match damaged_rows(store) {
        Some(tables) => format!("corrupt_store: {tables}"),
        None => admin(e),
    }
}

/// A service over `store` for `swarm receipt consume`: no transport and no listener;
/// it reads and writes only the hand-back record (SPEC §12.5).
fn local_service(store: SqliteStore) -> Service<SqliteStore> {
    service_over(store, Config::new(NodeId::from_u128(0)))
}

/// No command leases anything, so none reads the leases of every Swarm: a damaged one
/// stops no command on another (SPEC §15.11).
fn service_over(store: SqliteStore, config: Config) -> Service<SqliteStore> {
    Service::without_leases(
        store,
        Arc::new(os::SystemClock::new()),
        Arc::new(os::OsRandom),
        Arc::new(NoFaults),
        config,
    )
}

/// A service over `store` for the commands that run while the kernel is stopped: the
/// persisted configuration and node identity, no transport.
#[cfg(unix)]
fn offline_service(home: &Path, mut store: SqliteStore) -> Result<Service<SqliteStore>, String> {
    let mut settings = config::load(home, Config::new(NodeId::from_u128(0)))?;
    let fresh = NodeId::generate(&os::OsRandom).map_err(|_| "the randomness source failed")?;
    settings.config.node_id = store
        .node_id(fresh)
        .map_err(|_| "cannot read the node identity")?;
    Ok(service_over(store, settings.config))
}

/// `swarm adopt` is Unix-only, as `swarm downgrade`.
#[cfg(not(unix))]
fn adopt(_home: &Path, _operator: &str, _swarm: &str) -> Result<(), String> {
    Err("unsupported_platform: swarm adopt is Unix-only".into())
}

/// `swarm adopt` (SPEC §12.6): the home, the instance lock (held until this returns),
/// the store, then [`swarm_kernel::adopt::adopt`]. No socket is bound and no
/// discovery file is written on this path.
#[cfg(unix)]
fn adopt(home: &Path, operator: &str, swarm: &str) -> Result<(), String> {
    let operator: OperatorId = operator
        .parse()
        .map_err(|_| "--operator is not an operator ID".to_owned())?;
    let swarm = swarm
        .parse()
        .map_err(|_| "--swarm is not a Swarm ID".to_owned())?;
    home::check_home(home)?;
    let _lock = match home::lock(home, true)? {
        LockState::Held(l) => l,
        LockState::Busy => {
            return Err("kernel_running: stop `swarm-kernel serve` first".into());
        }
    };
    // Beside damage of another Swarm, as a kernel would serve this one (SPEC §15.11).
    let store = SqliteStore::open_beside_damage(home, Arc::new(NoFaults), true);
    let mut service = offline_service(home, store.map_err(not_opened)?)?;
    service
        .mark_damaged()
        .map_err(|e| format!("the ledger cannot be read ({})", e.code().as_str()))?;
    if !service.serves(&swarm) {
        return Err(format!(
            "corrupt_store: records of {swarm} are damaged, so it cannot be adopted; repair the \
             ledger first"
        ));
    }
    // The terminal opens only when the passphrase is needed.
    let mut tty = terminal::OnDemand::new(terminal::open);
    let record = swarm_kernel::adopt::adopt(&mut service, &mut tty, operator, &swarm, &os::now)?;
    if !record.adopted {
        // `eprintln!` would panic if stderr were unwritable.
        let _ = writeln!(
            std::io::stderr(),
            "swarm-kernel: {operator} already has this Swarm; nothing was changed"
        );
    }
    let out = serde_json::to_value(&record).map_err(|_| "cannot encode the record")?;
    match emit(&out) {
        // The adoption is committed: failing to print is not failing to adopt.
        Err(e) if record.adopted => {
            let _ = writeln!(
                std::io::stderr(),
                "swarm-kernel: {operator} now has the Swarm, but {e}"
            );
            Ok(())
        }
        other => other,
    }
}

/// `swarm downgrade prepare` is Unix-only, as `swarm downgrade`.
#[cfg(not(unix))]
fn prepare(
    _home: &Path,
    _swarm: &str,
    _native_mode: &str,
    _operation_id: &str,
    _out: std::path::PathBuf,
) -> Result<(), String> {
    Err("unsupported_platform: swarm downgrade prepare is Unix-only".into())
}

/// `swarm downgrade prepare` (SPEC §12.5): the home, the instance lock (held until this
/// returns), the ledger on a read-only connection, the configuration, then
/// [`swarm_kernel::prepare::prepare`]. The node identity is not needed, and reading it
/// would write one into a store that has none.
#[cfg(unix)]
fn prepare(
    home: &Path,
    swarm: &str,
    native_mode: &str,
    operation_id: &str,
    out: std::path::PathBuf,
) -> Result<(), String> {
    use swarm_kernel::prepare as steps;

    let args = steps::Args {
        home: home.to_path_buf(),
        swarm: swarm.parse().map_err(|_| "--swarm is not a Swarm ID")?,
        native_mode: swarm_kernel_core::ext_paseo::switch::NativeMode::parse(native_mode)
            .ok_or("--native-mode is off or shadow")?,
        operation: operation_id
            .parse()
            .map_err(|_| "--operation-id is not an operation ID")?,
        out,
    };
    home::check_home(home)?;
    let _lock = match home::lock(home, true)? {
        LockState::Held(l) => l,
        LockState::Busy => {
            return Err("kernel_running: stop `swarm-kernel serve` first".into());
        }
    };
    let mut store = SqliteStore::open_read_only(home, Arc::new(NoFaults)).map_err(|e| match e {
        OpenError::Corrupt | OpenError::NobodysPassphrase => format!("corrupt_store: {e}"),
        e => not_opened(e),
    })?;
    // The operator is found only now, so every line about one is said.
    say_what_is_over(&mut store, &[swarm, " op_"]);
    let settings = config::load(home, Config::new(NodeId::from_u128(0)))?;
    let mut service = service_over(store, settings.config);
    let done = steps::prepare(&mut service, &args, &mut |path, body| {
        home::write_request_file(path, body)
    })?;
    let mut err = std::io::stderr();
    // The file is written: failing to print is not failing to prepare.
    if let Err(e) = emit(&done.summary) {
        let _ = writeln!(
            err,
            "swarm-kernel: {} is written, but {e}",
            operator::shown_path(&done.path)
        );
    }
    let _ = writeln!(err, "{}", operator::message(&done.text));
    Ok(())
}

/// `swarm downgrade` is Unix-only (SPEC §12.3): it reads a passphrase. Fails closed
/// before touching the home. Code-reviewed only: no non-Unix build is checked.
#[cfg(not(unix))]
fn downgrade(_home: &Path, _request: &Path, _receipt: &Path) -> Result<(), String> {
    Err("unsupported_platform: swarm downgrade is Unix-only".into())
}

/// `swarm downgrade` (SPEC §12.5; Lead ruling #1504 item 3): the home, the instance
/// lock (`kernel_running` while `serve` holds it), the store (migrated under the
/// lock), the request, then [`swarm_kernel::downgrade::downgrade`] over a service
/// built from the persisted configuration with no transport. No socket is bound
/// and no discovery file is written on this path.
#[cfg(unix)]
fn downgrade(home: &Path, request_path: &Path, receipt: &Path) -> Result<(), String> {
    use swarm_kernel::downgrade as offline;

    home::check_home(home)?;
    let _lock = match home::lock(home, true)? {
        LockState::Held(l) => l,
        LockState::Busy => {
            return Err(
                "kernel_running: stop `swarm-kernel serve` first; a running kernel \
                        is downgraded online with paseo.swarm.mode.begin"
                    .into(),
            );
        }
    };
    let mut store = SqliteStore::open(home, Arc::new(NoFaults)).map_err(not_opened)?;
    let bytes = home::read_private_file(request_path, operator::MAX_REQUEST_BYTES)?;
    let request = offline::parse_request(&bytes)?;
    let receipt = offline::receipt_path(receipt, &request)?;
    let (swarm, operator) = (
        &request.offline.params.swarm_id.0,
        &request.offline.operator,
    );
    say_what_is_over(&mut store, &[&swarm.to_string(), &operator.to_string()]);
    let mut service = offline_service(home, store)?;
    // The terminal opens only when the passphrase is needed.
    let mut tty = terminal::OnDemand::new(terminal::open);
    let out = offline::downgrade(
        &mut service,
        &mut tty,
        &request,
        &receipt,
        &os::now,
        &mut |path, body| home::write_receipt_file(path, body).map(drop),
    )
    .map_err(|e| {
        // One more line after the unchanged error line (SPEC §12.5 "A stale request").
        if e == offline::STALE {
            let hint = swarm_kernel::prepare::stale_hint(home, &request.offline.params);
            format!("{e}\nswarm-kernel: {hint}")
        } else {
            e
        }
    })?;
    if let Some(note) = &out.note {
        complain(note);
    }
    emit(&serde_json::to_value(&out.record).map_err(|_| "cannot encode the record")?)
}

const STDOUT_FAILED: &str = "cannot write the token to stdout";

/// `credential show` (SPEC §12.3): every credential, of a ledger that a kernel would serve,
/// from one commit. It changes nothing, and no damaged row hides one.
fn credentials(
    home: &Path,
    swarm: Option<String>,
    issuer: Option<String>,
    all: bool,
) -> Result<(), String> {
    home::check_home(home)?;
    let swarm = swarm.map(|s| {
        s.parse()
            .map_err(|_| "--swarm is not a Swarm ID".to_owned())
    });
    let issuer = issuer.map(|i| match parse_principal(&i) {
        Ok(p @ (PrincipalRef::Operator(_) | PrincipalRef::Driver(_))) => Ok(p),
        _ => Err("--issuer is not the ID of an operator or a driver".to_owned()),
    });
    let (swarm, issuer) = (swarm.transpose()?, issuer.transpose()?);
    let (store, _lock) = open_beside_damage(home)?.map_err(opening)?;
    let mut service = local_service(store);
    service
        .mark_damaged()
        .map_err(|e| format!("the ledger cannot be read ({})", e.code().as_str()))?;
    // `usable` goes by the same reading of the clock.
    let now = service.observe_wall();
    let which = Shown {
        swarm,
        issuer,
        all,
        now,
    };
    let store = service.store();
    let shown = store.at_one_commit(|| {
        let rows = store.show_credentials(&which)?;
        let entries = rows.into_iter().map(|c| {
            let entry = service
                .credential_entry(c)
                .map_err(|_| StoreError::Unavailable)?;
            serde_json::to_value(entry).map_err(|_| StoreError::Unavailable)
        });
        entries.collect::<Result<Vec<Value>, StoreError>>()
    });
    let shown = shown
        .and_then(|r| r)
        .map_err(|_| "the ledger cannot be read".to_owned())?;
    print_escaped(&json!({ "credentials": shown }))
}

/// `session list` (SPEC §12.3), of a ledger that a kernel would serve. Changes nothing.
fn sessions(home: &Path, swarm: &str) -> Result<(), String> {
    home::check_home(home)?;
    let swarm = swarm.parse().map_err(|_| "--swarm is not a Swarm ID")?;
    let (store, _lock) = open_beside_damage(home)?.map_err(opening)?;
    let shown = store.at_one_commit(|| sessions::list(&store, &swarm));
    let shown = shown.map_err(|e| format!("the ledger cannot be read: {e}"))??;
    print_escaped(&shown)
}

/// `session accept` (SPEC §12.3), whether or not a kernel runs.
fn accept_sessions(
    home: &Path,
    operator: &str,
    swarm: &str,
    members: Vec<String>,
) -> Result<(), String> {
    home::check_home(home)?;
    let operator: OperatorId = operator
        .parse()
        .map_err(|_| "--operator is not an operator ID")?;
    let swarm = swarm.parse().map_err(|_| "--swarm is not a Swarm ID")?;
    let which = if members.is_empty() {
        sessions::Which::All
    } else {
        let parsed = members.iter().map(|m| m.parse());
        let parsed: Result<_, _> = parsed.collect();
        sessions::Which::Members(parsed.map_err(|_| "--member is not a member ID")?)
    };
    let (store, _lock) = open_beside_damage(home)?.map_err(opening)?;
    let mut service = local_service(store);
    service
        .mark_damaged()
        .map_err(|e| format!("the ledger cannot be read ({})", e.code().as_str()))?;
    let open = || terminal::open().map_err(|e| e.to_string());
    let done = sessions::accept(&mut service, open, operator, &swarm, &which, &os::now)?;
    let accepted = done.get("accepted").and_then(Value::as_array);
    if accepted.is_some_and(Vec::is_empty) {
        complain("nothing was changed: there is no suspended session to accept");
    }
    let left = done.get("still_suspended").and_then(Value::as_u64);
    if let Some(left @ 1..) = left {
        complain(&format!(
            "{left} other session(s) of this Swarm are still suspended. Look at them: swarm-kernel \
             session list --swarm {swarm}"
        ));
    }
    emit(&done).inspect_err(|_| {
        complain("The change stands. Look at it: swarm-kernel session list");
    })
}

/// Prints one JSON object on stdout whose text nothing in the kernel chose: a character that
/// acts on a terminal is escaped.
fn print_escaped(value: &Value) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", summary::escaped(value))
        .and_then(|()| out.flush())
        .map_err(|_| "cannot write to stdout".to_owned())
}

/// SPEC §12.2 token delivery. With a token file: create it exclusively, write and
/// sync the token, then commit; remove the file if the commit fails. Without: commit,
/// then print; a token is never printed on an error path.
fn deliver(
    token_file: Option<&Path>,
    id: &PrincipalRef,
    token: &[u8; 32],
    commit: impl FnOnce(&[u8; 32]) -> Result<serde_json::Map<String, Value>, AdminError>,
) -> Result<(), String> {
    let text = auth::token_text(token);
    match token_file {
        Some(path) => {
            let written = home::write_token_file(path, &text)?;
            let mut out = commit(token).map_err(|e| {
                let _ = std::fs::remove_file(&written);
                admin(e)
            })?;
            out.insert("principal_id".into(), json!(name(id)));
            let file = written.display().to_string();
            out.insert("token_file".into(), json!(file));
            emit(&Value::Object(out))
        }
        None => {
            let mut out = commit(token).map_err(admin)?;
            out.insert("principal_id".into(), json!(name(id)));
            out.insert("token".into(), json!(text));
            emit(&Value::Object(out)).map_err(|_| STDOUT_FAILED.to_owned())
        }
    }
}

/// A principal that is revoked already is no error, so its row is not there. The row that a
/// repair puts back has the old token.
const NOBODY_TO_REVOKE: &str = "No principal has this ID in the ledger, so nothing is revoked. \
    If its row was lost, run this command again after the repair and before the kernel starts.";

fn admin(e: AdminError) -> String {
    match e {
        AdminError::NotFound => "unknown or revoked principal".into(),
        AdminError::Random => "the randomness source failed".into(),
        AdminError::Store(_) => "the store refused the change".into(),
    }
}

fn name(id: &PrincipalRef) -> String {
    id.to_string()
}

fn kind(id: &PrincipalRef) -> &'static str {
    id.kind()
}

fn parse_principal(text: &str) -> Result<PrincipalRef, String> {
    if let Ok(o) = text.parse() {
        return Ok(PrincipalRef::Operator(o));
    }
    if let Ok(o) = text.parse() {
        return Ok(PrincipalRef::Observer(o));
    }
    text.parse()
        .map(PrincipalRef::Driver)
        .map_err(|_| "--id is not a principal ID".into())
}

/// Opens the store for a `principal` command. Holding the lock allows migrating;
/// while `serve` holds it an older schema is refused (SPEC §12.3).
fn open_store(home: &Path) -> Result<(SqliteStore, Option<home::Lock>), String> {
    open_ledger(home, SqliteStore::open_with)?.map_err(opening)
}

/// As [`open_store`], for the commands that take a ledger that a kernel would serve,
/// whether or not one runs (SPEC §12.3 "Beside damage").
fn open_beside_damage(home: &Path) -> Result<Opened, String> {
    open_ledger(home, SqliteStore::open_beside_damage)
}

type Opened = Result<(SqliteStore, Option<home::Lock>), OpenError>;
type Open = fn(&Path, Arc<dyn FaultInjector>, bool) -> Result<SqliteStore, OpenError>;

fn opening(e: OpenError) -> String {
    match e {
        OpenError::Incompatible(_) => format!("ledger_incompatible: {e}"),
        OpenError::WrongNumber(_) => format!("corrupt_store: {e}"),
        OpenError::NewerVersion(_) => format!("ledger_newer: {e}"),
        e => e.to_string(),
    }
}

/// As [`opening`], for the commands that say where another failure comes from.
#[cfg(unix)]
fn not_opened(e: OpenError) -> String {
    match e {
        OpenError::Incompatible(_) | OpenError::WrongNumber(_) | OpenError::NewerVersion(_) => {
            opening(e)
        }
        e => format!("store: {e}"),
    }
}

fn open_ledger(home: &Path, open: Open) -> Result<Opened, String> {
    let faults: Arc<dyn FaultInjector> = Arc::new(NoFaults);
    Ok(match home::lock(home, true)? {
        LockState::Held(lock) => open(home, faults, true).map(|s| (s, Some(lock))),
        LockState::Busy => open(home, faults, false).map(|s| (s, None)),
    })
}

/// What `principal revoke` says about a ledger that it cannot rely on (SPEC §15.4).
fn not_revoked(e: &OpenError, id: &str) -> String {
    format!(
        "{e}. No record in it can be trusted, so {id} is not revoked and nothing was recorded. \
         A kernel that is already running keeps serving this ledger: stop it to take the \
         access away at once. That stops every Swarm on it, and it may not start again until \
         the ledger is repaired"
    )
}

fn status(home: &Path) -> Result<(), String> {
    let mut out = serde_json::Map::new();
    out.insert("running".into(), json!(false));
    out.insert("versions".into(), json!(protocol_versions()));
    if std::fs::symlink_metadata(home).is_ok() {
        // `status` creates nothing (SPEC §12.3): no probe file, only a lock attempt.
        home::check_home_readonly(home)?;
        if home::running(home)? {
            out.insert("running".into(), json!(true));
            if let Some(d) = home::read_discovery(home)
                && d.get("format").and_then(Value::as_u64) == Some(1)
            {
                for key in ["kernel_instance_id", "pid"] {
                    if let Some(v) = d.get(key) {
                        out.insert(key.into(), v.clone());
                    }
                }
            }
        }
    }
    emit(&Value::Object(out))
}

#[cfg(not(unix))]
fn serve(_home: &Path) -> Result<(), String> {
    Err("unsupported platform: serve needs the platform crate (named pipes, ACLs)".into())
}

#[cfg(unix)]
fn serve(home: &Path) -> Result<(), String> {
    use swarm_kernel_core::ids::KernelInstanceId;
    use swarm_kernel_core::traits::RandomSource;
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_transport::Log;

    home::ensure_dir(home)?;
    let owner = home::check_home(home)?;
    let mut settings = config::load(home, Config::new(NodeId::from_u128(0)))?;
    let log = Arc::new(log::FileLog::new(home, log::MAX_BYTES)?);
    // The lock is declared first, so it is released last.
    let lock = match home::lock(home, true)? {
        LockState::Held(l) => l,
        LockState::Busy => return Err("another instance holds the kernel home's lock".into()),
    };
    let mut created = Created::new(home);
    let rng = os::OsRandom;
    let mut store = SqliteStore::open_to_serve(home, Arc::new(NoFaults)).map_err(not_opened)?;
    for note in store.take_start_notes() {
        log.warn(&format!("start: {note}"));
    }
    let fresh = NodeId::generate(&rng).map_err(|_| "the randomness source failed")?;
    let node = store
        .node_id(fresh)
        .map_err(|_| "cannot read the node identity")?;
    settings.config.node_id = node;
    // Stale files may be removed only while holding the lock.
    home::remove_discovery(home);
    let socket = home::socket_path(home, owner)?;
    home::clear_stale_socket(&socket)?;
    let instance = KernelInstanceId::generate(&rng).map_err(|_| "the randomness source failed")?;
    // Grants of earlier instances never authorize (SPEC §12.4): purged at start.
    swarm_kernel_core::operator::OperatorStore::purge_grants(&mut store, instance, os::now())
        .map_err(|_| "cannot purge earlier grants")?;
    settings.config.kernel_instance = Some(instance);
    let mut secret = [0u8; 32];
    rng.fill(&mut secret)
        .map_err(|_| "the randomness source failed")?;

    // Before anything announces this kernel: a ledger it cannot serve stops it here.
    let mut service = Service::to_serve(
        store,
        Arc::new(os::SystemClock::new()),
        Arc::new(os::OsRandom),
        Arc::new(NoFaults),
        settings.config,
    )
    .map_err(|e| format!("service: {}", e.code().as_str()))?;
    let started = service.start();
    for note in service.take_notes() {
        log.warn(&format!("start: {note}"));
    }
    started.map_err(|e| format!("the check of the ledger failed: {}", e.code().as_str()))?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "cannot start the runtime")?;
    let drained = runtime.block_on(async {
        // Before anything of this kernel can be seen: whoever finds the discovery file may
        // stop the kernel at once, and it leaves nothing behind.
        let mut signals = Signals::install()?;
        let listener = tokio::net::UnixListener::bind(&socket)
            .map_err(|_| format!("cannot listen on {}", socket.display()))?;
        created.socket(&socket)?;
        let discovery = json!({
            "format": 1,
            "versions": protocol_versions(),
            "endpoint": { "transport": "unix", "path": socket.display().to_string() },
            "kernel_instance_id": instance.to_string(),
            "pid": std::process::id(),
            "discovery_secret": swarm_kernel_proto::b64::encode(&secret),
        });
        home::write_discovery(home, discovery.to_string().as_bytes(), &rng)?;
        created.discovery = true;
        log.info(&format!(
            "serving: instance {instance}, node {node}, socket {}",
            socket.display()
        ));
        let hello = KernelHello {
            versions: swarm_kernel_proto::SUPPORTED_VERSIONS.to_vec(),
            instance,
            node,
            max_frame: settings.max_frame,
            secret,
        };
        let home_path = home.to_path_buf();
        let signal_log = log.clone();
        let shutdown = async move {
            signals.next().await;
            signal_log.info("shutdown requested");
            // The discovery file goes first, so no client starts a new session.
            home::remove_discovery(&home_path);
            // A second signal exits at once.
            tokio::spawn(async move {
                signals.next().await;
                std::process::exit(1);
            });
        };
        let report = swarm_kernel_transport::serve(
            listener,
            service,
            hello,
            settings.limits,
            owner,
            shutdown,
            log.clone(),
        )
        .await
        .map_err(|e| format!("transport: {}", e.code().as_str()))?;
        drop(report.service); // closes the store
        Ok::<bool, String>(report.drained)
    })?;
    drop(runtime);
    drop(created); // the socket (if still ours) and the discovery file
    log.info(if drained {
        "stopped"
    } else {
        "stopped; requests did not drain"
    });
    drop(lock);
    if drained {
        Ok(())
    } else {
        Err("requests did not finish before the drain deadline".into())
    }
}

/// The signals that ask the kernel to stop. From here on they no longer end the process by
/// themselves.
#[cfg(unix)]
struct Signals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn install() -> Result<Self, String> {
        use tokio::signal::unix::{SignalKind, signal};
        let on = |kind| signal(kind).map_err(|_| "cannot handle signals".to_owned());
        Ok(Self {
            int: on(SignalKind::interrupt())?,
            term: on(SignalKind::terminate())?,
        })
    }

    async fn next(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
        }
    }
}

/// Files this process created; removed when dropped (on success and on failure).
#[cfg(unix)]
struct Created {
    home: std::path::PathBuf,
    socket: Option<(std::path::PathBuf, u64, u64)>,
    discovery: bool,
}

#[cfg(unix)]
impl Created {
    fn new(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
            socket: None,
            discovery: false,
        }
    }

    /// Records the bound socket (owner-only) by device and inode.
    fn socket(&mut self, path: &Path) -> Result<(), String> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|_| "cannot restrict the socket")?;
        let meta = std::fs::symlink_metadata(path).map_err(|_| "the socket vanished")?;
        self.socket = Some((path.to_path_buf(), meta.dev(), meta.ino()));
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Created {
    fn drop(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if self.discovery {
            home::remove_discovery(&self.home);
        }
        if let Some((path, dev, ino)) = &self.socket
            && std::fs::symlink_metadata(path).is_ok_and(|m| m.dev() == *dev && m.ino() == *ino)
        {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Says after the rotation or revocation of the operator `op` that a passphrase of nobody is
/// left, what holds it back and what to do (SPEC §12.4). The change is committed, so an error
/// here is only a line.
fn nobodys_left(store: &SqliteStore, op: &OperatorId) -> Option<String> {
    Some(match store.nobodys_left(op) {
        Ok(None) => return None,
        Err(_) => "cannot read whether a passphrase is left that names no operator".to_owned(),
        Ok(Some(NobodysLeft { holders, refused })) => {
            let mut text = "a row of the table operator_passphrase still names no operator. It \
                            stays, because it may be the passphrase of another one."
                .to_owned();
            if refused {
                text.push_str(" The kernel refuses to start.");
            }
            for h in holders {
                text.push_str(&match h {
                    Holder::Operator(o) => format!(" {o} has no passphrase."),
                    Holder::Damaged(p) => format!(
                        " The row of {} in the table principals is damaged: repair it first.",
                        name(&p)
                    ),
                    Holder::Unreadable(row) => format!(
                        " A principal has no readable ID (table principals, rowid {row}): repair \
                         its ID first."
                    ),
                });
            }
            text.push_str(
                " Then put the ID of its operator back into that row. If nobody knows it, revoke \
                 all but one of the operators without a passphrase and rotate the last one: that \
                 deletes the row.",
            );
            text
        }
    })
}

/// The drivers and observers that `principal revoke` of the operator `id` could not tell
/// to be its own (SPEC §15.4 "Damaged records"). `principal list` stops at such a row, so
/// this is where a human learns their IDs.
fn left_text(id: &PrincipalRef, done: &Revocation) -> Option<String> {
    let mut parts: Vec<String> = done.left.iter().map(name).collect();
    if done.left_more > 0 {
        parts.push(format!("{} more", done.left_more));
    }
    if done.left_unnamed > 0 {
        parts.push(format!("{} whose ID cannot be read", done.left_unnamed));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "these drivers or observers are not revoked, because the operator stored for them \
         cannot be read or does not exist: {}. If one of them belongs to {}, revoke it by \
         its ID: swarm-kernel principal revoke --id <principal_id>",
        parts.join(", "),
        name(id)
    ))
}
