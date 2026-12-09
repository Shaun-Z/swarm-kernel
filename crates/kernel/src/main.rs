//! `swarm-kernel` (SPEC §12): serves the kernel protocol on a local socket and
//! administers principals. Output is one JSON object on stdout; diagnostics go to
//! stderr; the exit status is 0 on success.

mod cli;
mod config;
mod home;
mod log;
mod os;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};
use swarm_kernel_core::traits::{FaultInjector, NoFaults, PrincipalRef};
use swarm_kernel_server::auth::{self, AdminError};
use swarm_kernel_store::{OpenError, SqliteStore};

use crate::cli::{Command, Invocation};
use crate::home::LockState;

const PROTOCOL_VERSIONS: [&str; 1] = ["0.1"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let invocation = match cli::parse(&args) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("swarm-kernel: {e}");
            return ExitCode::from(2);
        }
    };
    match run(invocation) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("swarm-kernel: {e}");
            ExitCode::from(1)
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
            "protocol_versions": PROTOCOL_VERSIONS,
        })),
        Command::Status => status(&home::resolve(inv.home.as_deref())?),
        Command::Serve => serve(&home::resolve(inv.home.as_deref())?),
        Command::List => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let (store, _lock) = open_store(&home)?;
            let list = auth::list_principals(&store).map_err(admin)?;
            let items: Vec<Value> = list
                .iter()
                .map(|p| {
                    let mut o = json!({
                        "principal_id": name(&p.id),
                        "kind": kind(&p.id),
                        "scopes": p.scopes.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        "revoked": p.revoked,
                    });
                    if let (Some(op), Some(obj)) = (p.operator, o.as_object_mut()) {
                        obj.insert("operator".into(), json!(op.to_string()));
                    }
                    o
                })
                .collect();
            emit(&json!({ "principals": items }))
        }
        Command::Revoke { id } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::check_home(&home)?;
            let id = parse_principal(&id)?;
            let (mut store, _lock) = open_store(&home)?;
            auth::revoke_principal(&mut store, &id, os::now()).map_err(admin)?;
            emit(&json!({ "principal_id": name(&id), "revoked": true }))
        }
        Command::Create {
            operator: _,
            driver_of,
            token_file,
        } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::ensure_dir(&home)?;
            home::check_home(&home)?;
            let operator = driver_of
                .map(|o| {
                    o.parse()
                        .map_err(|_| "--operator is not an operator ID".to_owned())
                })
                .transpose()?;
            let (mut store, _lock) = open_store(&home)?;
            let (id, token) =
                auth::new_principal(&os::OsRandom, operator.is_some()).map_err(admin)?;
            deliver(token_file.as_deref(), &id, &token, |t| {
                auth::commit_principal(&mut store, id, operator, t, os::now())
            })
            .map_err(|e| {
                // stdout failed after the commit: the principal must not stay usable.
                if e == STDOUT_FAILED {
                    let _ = auth::revoke_principal(&mut store, &id, os::now());
                }
                e
            })
        }
        Command::Rotate { id, token_file } => {
            let home = home::resolve(inv.home.as_deref())?;
            home::ensure_dir(&home)?;
            home::check_home(&home)?;
            let id = parse_principal(&id)?;
            let (mut store, _lock) = open_store(&home)?;
            let token = auth::fresh_token(&os::OsRandom).map_err(admin)?;
            deliver(token_file.as_deref(), &id, &token, |t| {
                auth::commit_rotation(&mut store, &id, t, os::now())
            })
        }
    }
}

const STDOUT_FAILED: &str = "cannot write the token to stdout";

/// SPEC §12.2 token delivery. With a token file: create it exclusively, write and
/// sync the token, then commit; remove the file if the commit fails. Without: commit,
/// then print; a token is never printed on an error path.
fn deliver(
    token_file: Option<&Path>,
    id: &PrincipalRef,
    token: &[u8; 32],
    commit: impl FnOnce(&[u8; 32]) -> Result<(), AdminError>,
) -> Result<(), String> {
    let text = auth::token_text(token);
    match token_file {
        Some(path) => {
            let written = home::write_token_file(path, &text)?;
            if let Err(e) = commit(token) {
                let _ = std::fs::remove_file(&written);
                return Err(admin(e));
            }
            emit(&json!({
                "principal_id": name(id),
                "token_file": written.display().to_string(),
            }))
        }
        None => {
            commit(token).map_err(admin)?;
            emit(&json!({ "principal_id": name(id), "token": text }))
                .map_err(|_| STDOUT_FAILED.to_owned())
        }
    }
}

fn admin(e: AdminError) -> String {
    match e {
        AdminError::NotFound => "unknown or revoked principal".into(),
        AdminError::Random => "the randomness source failed".into(),
        AdminError::Store(_) => "the store refused the change".into(),
    }
}

fn name(id: &PrincipalRef) -> String {
    match id {
        PrincipalRef::Operator(o) => o.to_string(),
        PrincipalRef::Driver(d) => d.to_string(),
    }
}

fn kind(id: &PrincipalRef) -> &'static str {
    match id {
        PrincipalRef::Operator(_) => "operator",
        PrincipalRef::Driver(_) => "driver",
    }
}

fn parse_principal(text: &str) -> Result<PrincipalRef, String> {
    if let Ok(o) = text.parse() {
        return Ok(PrincipalRef::Operator(o));
    }
    text.parse()
        .map(PrincipalRef::Driver)
        .map_err(|_| "--id is not a principal ID".into())
}

/// Opens the store for a `principal` command. Holding the lock allows migrating;
/// while `serve` holds it an older schema is refused (SPEC §12.3).
fn open_store(home: &Path) -> Result<(SqliteStore, Option<home::Lock>), String> {
    let faults: Arc<dyn FaultInjector> = Arc::new(NoFaults);
    match home::lock(home, true)? {
        LockState::Held(lock) => {
            let store = SqliteStore::open(home, faults).map_err(|e| e.to_string())?;
            Ok((store, Some(lock)))
        }
        LockState::Busy => match SqliteStore::open_with(home, faults, false) {
            Ok(store) => Ok((store, None)),
            Err(OpenError::NeedsMigration(_)) => {
                Err("the store needs an upgrade; stop the kernel (serve) to upgrade".into())
            }
            Err(e) => Err(e.to_string()),
        },
    }
}

fn status(home: &Path) -> Result<(), String> {
    let mut out = serde_json::Map::new();
    out.insert("running".into(), json!(false));
    out.insert("versions".into(), json!(PROTOCOL_VERSIONS));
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
    use swarm_kernel_core::ids::{KernelInstanceId, NodeId};
    use swarm_kernel_core::traits::{PrincipalStore, RandomSource};
    use swarm_kernel_proto::preauth::KernelHello;
    use swarm_kernel_server::{Config, Service};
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
    let mut store =
        SqliteStore::open(home, Arc::new(NoFaults)).map_err(|e| format!("store: {e}"))?;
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
    let mut secret = [0u8; 32];
    rng.fill(&mut secret)
        .map_err(|_| "the randomness source failed")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "cannot start the runtime")?;
    let drained = runtime.block_on(async {
        let listener = tokio::net::UnixListener::bind(&socket)
            .map_err(|_| format!("cannot listen on {}", socket.display()))?;
        created.socket(&socket)?;
        let discovery = json!({
            "format": 1,
            "versions": PROTOCOL_VERSIONS,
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
        let service = Service::new(
            store,
            Arc::new(os::SystemClock::new()),
            Arc::new(os::OsRandom),
            Arc::new(NoFaults),
            settings.config,
        )
        .map_err(|e| format!("service: {}", e.code().as_str()))?;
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
            wait_for_signal().await;
            signal_log.info("shutdown requested");
            // The discovery file goes first, so no client starts a new session.
            home::remove_discovery(&home_path);
            // A second signal exits at once.
            tokio::spawn(async {
                wait_for_signal().await;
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

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut int), Ok(mut term)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = int.recv() => {}
        _ = term.recv() => {}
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
