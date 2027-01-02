//! The kernel side of the pre-authentication phase (SPEC §5), without I/O.
//!
//! A transport feeds each complete frame payload to [`PreAuth::on_payload`] and acts on
//! the returned [`PreAuthStep`]. Every error before authentication completes closes
//! the connection; schema violations in `hello` or `auth` are `protocol_error`. The
//! handshake deadline and the unauthenticated-connection cap belong to the transport.

use crate::ext_paseo::serves_extension;
use swarm_kernel_core::error::KernelError;
use swarm_kernel_core::ids::{KernelInstanceId, NodeId, SwarmId};
use swarm_kernel_core::traits::RandomSource;

use crate::envelope::{self, Envelope, Method, encode_error, encode_response};
use crate::frame::{MAX_FRAME, PRE_AUTH_MAX_FRAME};
use crate::handshake::{
    AuthParams, AuthResult, CapabilityName, ClientRole, HelloParams, HelloResult, Principal,
    PrincipalKind, Version, negotiate_capabilities, proof, select_version, transcript,
    validate_hello,
};
use crate::text::{Bytes32, Str};

/// What the kernel presents in `hello`.
#[derive(Clone)]
pub struct KernelHello {
    pub versions: Vec<Version>,
    pub instance: KernelInstanceId,
    pub node: NodeId,
    /// Post-authentication frame limit, chosen by the kernel alone.
    pub max_frame: u32,
    /// The discovery secret; never printed.
    pub secret: [u8; 32],
}

impl std::fmt::Debug for KernelHello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KernelHello")
            .field("versions", &self.versions)
            .field("instance", &self.instance)
            .field("node", &self.node)
            .field("max_frame", &self.max_frame)
            .finish_non_exhaustive()
    }
}

/// Resolves a bearer token to the principal it was issued to. Implementations compare
/// tokens in constant time and never log them.
pub trait TokenVerifier {
    fn verify(&self, token: &[u8; 32]) -> Option<Login>;

    /// [`Self::verify`] for a client that logs in as `kind`. A token of another kind is nobody's
    /// here, and takes the same way to its refusal.
    fn verify_as(&self, token: &[u8; 32], kind: PrincipalKind) -> Option<Login> {
        self.verify(token).filter(|l| l.is_a(kind))
    }

    /// What a token gets for which [`Self::verify_as`] has just found nobody:
    /// [`KernelError::Unauthenticated`], or [`KernelError::NOT_READ`] for every token while nobody
    /// can read whose it is.
    fn refusal(&self) -> KernelError {
        KernelError::Unauthenticated
    }
}

/// What a token stands for. The answer names only the principal (SPEC §5): the number of
/// Swarms has no limit, and the client reads them with `swarm.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login {
    pub principal: Principal,
    pub scopes: Vec<Str<SwarmId>>,
}

impl Login {
    /// Whether it is a valid principal of `kind`.
    pub fn is_a(&self, kind: PrincipalKind) -> bool {
        self.principal.kind == kind && self.principal.is_valid()
    }
}

/// The authenticated outcome handed to the post-auth dispatcher.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authenticated {
    pub role: ClientRole,
    /// The negotiated, proof-bound protocol version (SPEC §5, §13.1).
    pub version: Version,
    pub auth: Login,
    /// The capabilities the kernel accepted.
    pub capabilities: Vec<Str<CapabilityName>>,
    pub max_frame: u32,
}

/// What the transport must do after a payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreAuthStep {
    /// Write `reply` and keep reading.
    Continue { reply: Vec<u8> },
    /// Write `reply` and switch to the post-auth frame limit.
    Authenticated {
        reply: Vec<u8>,
        session: Box<Authenticated>,
    },
    /// Write `reply` if present, then close.
    Close { reply: Option<Vec<u8>> },
}

#[derive(Clone, Debug)]
enum Phase {
    AwaitHello,
    AwaitAuth {
        role: ClientRole,
        version: Version,
        capabilities: Vec<Str<CapabilityName>>,
    },
    Done,
}

/// One connection's pre-auth state.
#[derive(Debug)]
pub struct PreAuth {
    kernel: KernelHello,
    phase: Phase,
}

impl PreAuth {
    /// Returns `None` if `kernel.max_frame` is outside 16384–1048576 or no version is
    /// configured.
    pub fn new(kernel: KernelHello) -> Option<Self> {
        if !(PRE_AUTH_MAX_FRAME..=MAX_FRAME).contains(&kernel.max_frame)
            || kernel.versions.is_empty()
        {
            return None;
        }
        Some(Self {
            kernel,
            phase: Phase::AwaitHello,
        })
    }

    /// Handles one frame payload.
    pub fn on_payload(
        &mut self,
        payload: &[u8],
        random: &dyn RandomSource,
        tokens: &dyn TokenVerifier,
    ) -> PreAuthStep {
        let phase = std::mem::replace(&mut self.phase, Phase::Done);
        let (id, method, params) = match envelope::decode(payload) {
            Ok(Envelope::Request { id, method, params }) => (id, method, params),
            Ok(Envelope::Response { id, .. } | Envelope::Error { id, .. }) => {
                return close(
                    Some(id),
                    &KernelError::Protocol("unexpected envelope before authentication"),
                );
            }
            Ok(Envelope::Event { .. }) => {
                return close(None, &KernelError::Protocol("unexpected event"));
            }
            Err(e) => return close(e.id, &e.error),
        };
        match (phase, method) {
            (Phase::AwaitHello, Method::Hello) => {
                let Ok(hello) = envelope::typed::<HelloParams>(params) else {
                    return close(
                        Some(id),
                        &KernelError::Protocol("hello params do not match the schema"),
                    );
                };
                self.hello(id, &hello, random)
            }
            (
                Phase::AwaitAuth {
                    role,
                    version,
                    capabilities,
                },
                Method::Auth,
            ) => {
                let Ok(auth) = envelope::typed::<AuthParams>(params) else {
                    return close(
                        Some(id),
                        &KernelError::Protocol("auth params do not match the schema"),
                    );
                };
                self.auth(id, role, version, capabilities, &auth, tokens)
            }
            (Phase::Done, _) => close(None, &KernelError::Protocol("connection is closed")),
            _ => close(
                Some(id),
                &KernelError::Protocol("method not allowed before authentication"),
            ),
        }
    }

    fn hello(&mut self, id: u64, hello: &HelloParams, random: &dyn RandomSource) -> PreAuthStep {
        if validate_hello(hello).is_err() {
            return close(
                Some(id),
                &KernelError::Protocol("hello params do not match the schema"),
            );
        }
        let offered: Vec<Version> = hello.versions.iter().map(|v| v.0).collect();
        let Some(version) = select_version(&offered, &self.kernel.versions) else {
            let supported = self
                .kernel
                .versions
                .iter()
                .map(Version::to_string)
                .collect();
            return close(Some(id), &KernelError::UnsupportedVersion { supported });
        };
        let capabilities = negotiate_capabilities(hello.role, &hello.capabilities);
        // Observers belong to the extension (SPEC §15.12). The refusal comes before any
        // token, so it says nothing about one.
        if hello.role == ClientRole::Observer && !serves_extension(&capabilities) {
            return close(Some(id), &KernelError::Forbidden);
        }
        let mut nonce = [0u8; 32];
        if random.fill(&mut nonce).is_err() {
            return close(Some(id), &KernelError::Internal);
        }
        let mut result = HelloResult {
            version: Str(version),
            kernel_instance_id: Str(self.kernel.instance),
            node_id: Str(self.kernel.node),
            server_nonce: Bytes32(nonce),
            capabilities: capabilities.clone(),
            max_frame: self.kernel.max_frame,
            proof: Bytes32([0; 32]),
        };
        let Some(tag) = transcript(hello, &result)
            .ok()
            .and_then(|t| proof(&self.kernel.secret, &t))
        else {
            return close(Some(id), &KernelError::Internal);
        };
        result.proof = Bytes32(tag);
        match encode_response(id, &result) {
            Ok(reply) => {
                self.phase = Phase::AwaitAuth {
                    role: hello.role,
                    version,
                    capabilities,
                };
                PreAuthStep::Continue { reply }
            }
            Err(e) => close(Some(id), &e),
        }
    }

    fn auth(
        &mut self,
        id: u64,
        role: ClientRole,
        version: Version,
        capabilities: Vec<Str<CapabilityName>>,
        auth: &AuthParams,
        tokens: &dyn TokenVerifier,
    ) -> PreAuthStep {
        let token = match auth {
            AuthParams::Delegated(_) => {
                return close(Some(id), &KernelError::UnsupportedCredential);
            }
            AuthParams::Token(t) => &t.token.0,
        };
        let expected = match role {
            ClientRole::Operator => PrincipalKind::Operator,
            ClientRole::Driver => PrincipalKind::Driver,
            ClientRole::Observer => PrincipalKind::Observer,
            // A session credential (SPEC §15.3).
            ClientRole::Session => PrincipalKind::Session,
        };
        let Some(login) = tokens.verify_as(token, expected) else {
            return close(Some(id), &tokens.refusal());
        };
        let answer = AuthResult {
            principal: login.principal.clone(),
        };
        match encode_response(id, &answer) {
            Ok(reply) => PreAuthStep::Authenticated {
                reply,
                session: Box::new(Authenticated {
                    role,
                    version,
                    auth: login,
                    capabilities,
                    max_frame: self.kernel.max_frame,
                }),
            },
            Err(e) => close(Some(id), &e),
        }
    }
}

fn close(id: Option<u64>, error: &KernelError) -> PreAuthStep {
    PreAuthStep::Close {
        reply: id.and_then(|id| encode_error(id, error).ok()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use swarm_kernel_core::ids::SwarmId;
    use swarm_kernel_core::traits::RandomError;

    use crate::handshake::{Principal, client_verify};

    struct Fixed(u8);
    impl RandomSource for Fixed {
        fn fill(&self, out: &mut [u8]) -> Result<(), RandomError> {
            out.fill(self.0);
            Ok(())
        }
    }

    struct OneToken;
    impl TokenVerifier for OneToken {
        fn verify(&self, token: &[u8; 32]) -> Option<Login> {
            (token == &[0x33; 32]).then(|| Login {
                principal: Principal::new(
                    PrincipalKind::Driver,
                    "drv_0123456789ABCDEFGHJKMNPQRS".into(),
                    None,
                ),
                scopes: vec![Str(SwarmId::from_u128(1))],
            })
        }
    }

    fn kernel() -> PreAuth {
        kernel_of(vec![Version::V0_4])
    }

    fn kernel_of(versions: Vec<Version>) -> PreAuth {
        PreAuth::new(KernelHello {
            versions,
            instance: KernelInstanceId::from_u128(5),
            node: NodeId::from_u128(6),
            max_frame: MAX_FRAME,
            secret: [0x55; 32],
        })
        .unwrap()
    }

    fn send(k: &mut PreAuth, v: Value) -> PreAuthStep {
        k.on_payload(&serde_json::to_vec(&v).unwrap(), &Fixed(0x22), &OneToken)
    }

    fn hello(role: &str) -> Value {
        json!({"id":1,"method":"hello","params":{"versions":["0.4"],"role":role,"capabilities":["ack"],"client_nonce":"ERERERERERERERERERERERERERERERERERERERERERE"}})
    }

    fn error_code(step: &PreAuthStep) -> Option<String> {
        let PreAuthStep::Close { reply: Some(reply) } = step else {
            return None;
        };
        let v: Value = serde_json::from_slice(reply).unwrap();
        v["error"]["code"].as_str().map(str::to_owned)
    }

    #[test]
    fn full_handshake_verifies_on_the_client() {
        let mut k = kernel();
        let PreAuthStep::Continue { reply } = send(&mut k, hello("driver")) else {
            panic!("hello")
        };
        let Ok(Envelope::Response { result, .. }) = envelope::decode(&reply) else {
            panic!("response")
        };
        let result: HelloResult = envelope::typed(result).unwrap();
        let params: HelloParams =
            serde_json::from_value(hello("driver")["params"].clone()).unwrap();
        client_verify(
            &params,
            &result,
            KernelInstanceId::from_u128(5),
            &[0x55; 32],
        )
        .unwrap();
        let step = send(
            &mut k,
            json!({"id":2,"method":"auth","params":{"token":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"}}),
        );
        assert!(matches!(step, PreAuthStep::Authenticated { .. }));
    }

    #[test]
    fn pre_auth_errors_close_with_the_spec_codes() {
        let token = json!({"id":2,"method":"auth","params":{"token":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"}});
        assert_eq!(
            error_code(&send(&mut kernel(), token.clone())).as_deref(),
            Some("protocol_error")
        );
        let mut with_token = hello("driver");
        with_token["params"]["token"] = json!("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM");
        assert_eq!(
            error_code(&send(&mut kernel(), with_token)).as_deref(),
            Some("protocol_error")
        );
        assert_eq!(
            error_code(&send(&mut kernel(), hello("peer_node"))).as_deref(),
            Some("protocol_error")
        );
        let mut old = hello("driver");
        old["params"]["versions"] = json!(["0.0", "0.1", "0.2", "0.3"]);
        assert_eq!(
            error_code(&send(&mut kernel(), old)).as_deref(),
            Some("unsupported_version")
        );

        for (role, auth, code) in [
            ("driver", json!({"delegated":"x"}), "unsupported_credential"),
            (
                "driver",
                json!({"token":"REREREREREREREREREREREREREREREREREREREREREQ"}),
                "unauthenticated",
            ),
            (
                "operator",
                json!({"token":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"}),
                "unauthenticated",
            ),
            (
                "session",
                json!({"token":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM"}),
                "unauthenticated",
            ),
            (
                "driver",
                json!({"token":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM","x":1}),
                "protocol_error",
            ),
        ] {
            let mut k = kernel();
            assert!(matches!(
                send(&mut k, hello(role)),
                PreAuthStep::Continue { .. }
            ));
            let step = send(&mut k, json!({"id":2,"method":"auth","params":auth}));
            assert_eq!(error_code(&step).as_deref(), Some(code), "{role}");
            let PreAuthStep::Close { reply: Some(reply) } = step else {
                panic!()
            };
            assert!(
                !String::from_utf8_lossy(&reply).contains("MzMz"),
                "no secret echoed"
            );
        }
        let mut k = kernel();
        send(&mut k, hello("driver"));
        let step = send(&mut k, json!({"id":2,"method":"message.list","params":{}}));
        assert_eq!(error_code(&step).as_deref(), Some("protocol_error"));
        assert_eq!(
            send(&mut k, hello("driver")),
            PreAuthStep::Close { reply: None },
            "closed stays closed"
        );
    }

    /// SPEC §15.1, §15.12: who gets the echo, and that an observer needs it. It is refused
    /// before `auth`, so the answer says nothing about a token.
    #[test]
    fn the_extension_echo_and_the_observer() {
        for role in ["operator", "driver", "observer", "session"] {
            for asked in [true, false] {
                let case = format!("{role} asked {asked}");
                let mut k = kernel();
                let mut h = hello(role);
                h["params"]["capabilities"] = match asked {
                    true => json!(["ext.paseo"]),
                    false => json!([]),
                };
                let step = send(&mut k, h);
                let given = asked && role != "session";
                if role == "observer" && !given {
                    assert_eq!(error_code(&step).as_deref(), Some("forbidden"), "{case}");
                    // Closed: a token that follows is not looked at.
                    for token in ["MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM", "x"] {
                        let auth = json!({"id":2,"method":"auth","params":{"token":token}});
                        assert_eq!(
                            send(&mut k, auth),
                            PreAuthStep::Close { reply: None },
                            "{case}"
                        );
                    }
                    continue;
                }
                let PreAuthStep::Continue { reply } = step else {
                    panic!("{case}: {step:?}")
                };
                let reply: Value = serde_json::from_slice(&reply).unwrap();
                let echoed = &reply["result"]["capabilities"];
                let echo = echoed
                    .as_array()
                    .is_some_and(|c| c.contains(&json!("ext.paseo")));
                assert_eq!(echo, given, "{case}: {reply}");
            }
        }
    }

    #[test]
    fn rejects_out_of_range_max_frame() {
        let mut cfg = KernelHello {
            versions: vec![Version::V0_4],
            instance: KernelInstanceId::from_u128(1),
            node: NodeId::from_u128(1),
            max_frame: 16_383,
            secret: [0; 32],
        };
        assert!(PreAuth::new(cfg.clone()).is_none());
        cfg.max_frame = 1_048_577;
        assert!(PreAuth::new(cfg).is_none());
    }
}
