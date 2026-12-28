//! Makes the calls of one session, over as many connections as that takes: a kernel that
//! starts again and a credential that is renewed are nothing that the caller has to know.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use swarm_kernel_core::ErrorCode;
use swarm_kernel_core::ids::{KernelInstanceId, MemberId, SwarmId};
use swarm_kernel_proto::envelope::Method;
use swarm_kernel_proto::handshake::ClientRole;
use swarm_kernel_proto::text::Str;
use swarm_kernel_proto::wire::SessionRef;

use crate::connection::{CallError, Connection, Object, OpenError, Refusal};
use crate::discovery::Discovery;
use crate::token::Token;

/// The pause before another try to reach the kernel.
const PAUSE: Duration = Duration::from_millis(100);

#[derive(Clone, Debug)]
pub struct Options {
    /// The kernel home.
    pub home: PathBuf,
    pub credential_file: PathBuf,
    /// The most that one call may take, with every repeat.
    pub call: Duration,
    /// A connection that was not used for so long is closed. All sessions of a kernel share
    /// 48 connections (SPEC §15.3).
    pub idle: Duration,
}

impl Options {
    pub fn new(home: PathBuf, credential_file: PathBuf) -> Self {
        Self {
            home,
            credential_file,
            call: Duration::from_secs(10),
            idle: Duration::from_secs(30),
        }
    }
}

/// Who the credential speaks for. A process stays with the first one that it meets (F1): after
/// a reset, the old agent must not go on as the new one.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Identity {
    pub swarm_id: Str<SwarmId>,
    pub member_id: Str<MemberId>,
    pub session: SessionRef,
}

/// Why a call has no result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    Unreachable,
    /// The credential was refused, or belongs to somebody else now.
    Ended,
    /// There is no credential file that can be used.
    NoCredential,
    TooOld,
    TooLarge,
    Refused(Refusal),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    pub why: Why,
    /// An attempt may have reached the kernel without an answer.
    pub maybe_done: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Done {
    pub result: Object,
    /// An earlier attempt of this call may have reached the kernel too.
    pub repeated: bool,
}

#[derive(Debug)]
pub struct Agent {
    options: Options,
    identity: Option<Identity>,
    kernel: Option<KernelInstanceId>,
    connection: Option<(Connection, Instant)>,
}

impl Agent {
    pub fn new(options: Options) -> Self {
        Self {
            options,
            identity: None,
            kernel: None,
            connection: None,
        }
    }

    /// Known after the first call that reached the kernel.
    pub fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    /// The run of the kernel that the last connection went to. Each start has another one.
    pub fn kernel(&self) -> Option<KernelInstanceId> {
        self.kernel
    }

    /// The end of the time that one call of the user has.
    pub fn deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.options.call).unwrap_or(now)
    }

    /// How long nobody has to look after the connection, or `None` without one.
    pub fn idle_in(&self) -> Option<Duration> {
        let (_, used) = self.connection.as_ref()?;
        Some(self.options.idle.saturating_sub(used.elapsed()))
    }

    /// Closes a connection that was not used for the idle time.
    pub fn close_idle(&mut self) {
        if self.idle_in().is_some_and(|left| left.is_zero()) {
            self.connection = None;
        }
    }

    /// One call. Whatever may be repeated is repeated until `deadline`, so `params` have to
    /// be such that a repeat does nothing twice: each method of a session is so by nature, and
    /// `message.send` by its `idempotency_key`.
    pub fn call(
        &mut self,
        method: Method,
        params: &Value,
        deadline: Instant,
    ) -> Result<Done, Failed> {
        let mut maybe_done = false;
        let mut thrown_out = false;
        // The last `busy`, until a try may have arrived. A try that only runs out of time does
        // not take its place: the caller would hear that there is no kernel.
        let mut busy = None;
        loop {
            let error = match self.attempt(method, params, deadline) {
                Ok(result) => {
                    return Ok(Done {
                        result,
                        repeated: maybe_done,
                    });
                }
                Err(e) => e,
            };
            let (why, wait) = match error {
                Attempt::Lost => {
                    maybe_done = true;
                    busy = None;
                    (Why::Unreachable, PAUSE)
                }
                Attempt::Unreachable => {
                    let said = busy.take().filter(|_| deadline <= Instant::now());
                    (said.map_or(Why::Unreachable, Why::Refused), PAUSE)
                }
                // The credential ended while the connection was open. There may be a new one.
                // The kernel says so in place of the result of a call that it has carried out,
                // too (§15.16).
                Attempt::ThrownOut if !thrown_out => {
                    thrown_out = true;
                    maybe_done = true;
                    busy = None;
                    (Why::Ended, Duration::ZERO)
                }
                Attempt::ThrownOut => {
                    return Err(Failed {
                        why: Why::Ended,
                        maybe_done: true,
                    });
                }
                Attempt::Final(Why::Refused(r)) if r.is(ErrorCode::Busy) => match r.retry_after {
                    Some(wait) => {
                        busy = Some(r.clone());
                        (Why::Refused(r), wait.max(PAUSE))
                    }
                    None => {
                        return Err(Failed {
                            why: Why::Refused(r),
                            maybe_done,
                        });
                    }
                },
                Attempt::Final(why) => return Err(Failed { why, maybe_done }),
            };
            if deadline.saturating_duration_since(Instant::now()) <= wait {
                return Err(Failed { why, maybe_done });
            }
            std::thread::sleep(wait);
        }
    }

    fn attempt(
        &mut self,
        method: Method,
        params: &Value,
        deadline: Instant,
    ) -> Result<Object, Attempt> {
        self.close_idle();
        let mut connection = match self.connection.take().filter(|(c, _)| c.is_open()) {
            Some((connection, _)) => connection,
            None => self.open(deadline)?,
        };
        let done = connection.call(method, params, deadline);
        if connection.is_open() {
            self.connection = Some((connection, Instant::now()));
        }
        done.map_err(|e| match e {
            CallError::NotSent => Attempt::Unreachable,
            CallError::Lost => Attempt::Lost,
            CallError::TooLarge => Attempt::Final(Why::TooLarge),
            CallError::Refused(r) if r.is(ErrorCode::Unauthenticated) => Attempt::ThrownOut,
            CallError::Refused(r) => Attempt::Final(Why::Refused(r)),
        })
    }

    /// Reads the discovery file and the credential file anew for every connection.
    fn open(&mut self, deadline: Instant) -> Result<Connection, Attempt> {
        let mut refused = None;
        loop {
            let Ok(token) = Token::read(&self.options.credential_file) else {
                return Err(Attempt::Final(Why::NoCredential));
            };
            // The file still holds what the kernel refused, so nobody has renewed it.
            if refused.as_ref() == Some(&token) {
                return Err(Attempt::Final(Why::Ended));
            }
            let found = Discovery::read(&self.options.home).map_err(|_| Attempt::Unreachable)?;
            match Connection::open(&found, ClientRole::Session, &token, deadline) {
                Ok((connection, principal)) => {
                    self.stay(&principal)?;
                    self.kernel = Some(found.kernel_instance_id.0);
                    return Ok(connection);
                }
                Err(OpenError::Unavailable) => return Err(Attempt::Unreachable),
                Err(OpenError::NoCommonVersion) => return Err(Attempt::Final(Why::TooOld)),
                Err(OpenError::Refused(r)) if r.is(ErrorCode::Unauthenticated) => {
                    refused = Some(token);
                }
                Err(OpenError::Refused(r)) => return Err(Attempt::Final(Why::Refused(r))),
            }
        }
    }

    fn stay(&mut self, principal: &Value) -> Result<(), Attempt> {
        let is_session = principal.get("kind").and_then(Value::as_str) == Some("session");
        let Ok(now) = Identity::deserialize(principal) else {
            return Err(Attempt::Final(Why::Ended));
        };
        if !is_session || self.identity.as_ref().is_some_and(|first| *first != now) {
            return Err(Attempt::Final(Why::Ended));
        }
        self.identity = Some(now);
        Ok(())
    }
}

enum Attempt {
    /// No byte of the call left this process.
    Unreachable,
    Lost,
    /// The kernel no longer takes the credential of an open connection.
    ThrownOut,
    Final(Why),
}
