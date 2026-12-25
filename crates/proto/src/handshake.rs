//! Handshake (SPEC §5): version negotiation, the transcript encoding and the
//! HMAC-SHA256 proof that lets the client authenticate the kernel before it sends any
//! credential.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use crate::ext_paseo;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use swarm_kernel_core::ids::{
    CredentialId, DriverId, KernelInstanceId, MemberId, NodeId, ObserverId, OperatorId, SwarmId,
};

use crate::text::{Bytes32, Str};

/// Domain-separation label of the proof transcript.
pub const PROOF_LABEL: &str = "swarm-kernel/hello-proof/1";
/// Default handshake deadline (SPEC §5).
pub const HANDSHAKE_DEADLINE_MS: u64 = 5_000;
/// Default cap on concurrent unauthenticated connections (SPEC §5).
pub const MAX_UNAUTHENTICATED: usize = 16;

/// `MAJOR.MINOR`, each 0–9999 without leading zeros.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u16,
    pub minor: u16,
}

impl Version {
    pub const V0_1: Version = Version { major: 0, minor: 1 };
    /// 0.1 plus shadow comparison (SPEC §13).
    pub const V0_2: Version = Version { major: 0, minor: 2 };
    /// 0.2 plus operator grants, offline downgrade and kernel-primary (SPEC §14).
    pub const V0_3: Version = Version { major: 0, minor: 3 };
    /// The harness-neutral protocol (SPEC §15). Not offered yet.
    pub const V0_4: Version = Version { major: 0, minor: 4 };
}

fn parse_component(text: &str) -> Option<u16> {
    let canonical = !text.is_empty()
        && text.len() <= 4
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if canonical { text.parse().ok() } else { None }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid version")]
pub struct VersionError;

impl FromStr for Version {
    type Err = VersionError;
    fn from_str(text: &str) -> Result<Self, VersionError> {
        let (major, minor) = text.split_once('.').ok_or(VersionError)?;
        Ok(Version {
            major: parse_component(major).ok_or(VersionError)?,
            minor: parse_component(minor).ok_or(VersionError)?,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// The highest version both sides support, if any.
pub fn select_version(client: &[Version], kernel: &[Version]) -> Option<Version> {
    client.iter().filter(|v| kernel.contains(v)).max().copied()
}

/// `^[a-z][a-z0-9_.-]{0,63}$`
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityName(String);

impl FromStr for CapabilityName {
    type Err = VersionError;
    fn from_str(text: &str) -> Result<Self, VersionError> {
        let bytes = text.as_bytes();
        let ok = match bytes.split_first() {
            Some((first, rest)) => {
                first.is_ascii_lowercase()
                    && rest.len() <= 63
                    && rest.iter().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'_' | b'.' | b'-')
                    })
            }
            None => false,
        };
        if ok {
            Ok(Self(text.to_owned()))
        } else {
            Err(VersionError)
        }
    }
}

impl fmt::Display for CapabilityName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl CapabilityName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Driver capabilities the kernel accepts in 0.1 (SPEC §5). `consumed` and `withdraw`
/// are recognised but not accepted; unknown names are ignored.
pub const ACCEPTED_DRIVER_CAPABILITIES: [&str; 4] =
    ["ack", "idempotent_deliver", "lifecycle", "occupancy"];

/// Driver capabilities accepted only in sessions negotiated at 0.3 (SPEC §14.1).
pub const ACCEPTED_DRIVER_CAPABILITIES_0_3: [&str; 2] = [AVAILABILITY, "idempotent_lifecycle"];

/// Member availability (SPEC §14.15), for drivers and operators.
pub const AVAILABILITY: &str = "availability";

/// The kernel's echoed capabilities: accepted names the client offered, sorted
/// bytewise and deduplicated. `version` is the negotiated version.
pub fn negotiate_capabilities(
    role: ClientRole,
    version: Version,
    offered: &[Str<CapabilityName>],
) -> Vec<Str<CapabilityName>> {
    let extension = |name: &str| version >= Version::V0_3 && name == ext_paseo::CAPABILITY;
    let accepted = |name: &&str| match role {
        ClientRole::Driver => {
            ACCEPTED_DRIVER_CAPABILITIES.contains(name)
                || (version >= Version::V0_3 && ACCEPTED_DRIVER_CAPABILITIES_0_3.contains(name))
                || extension(name)
        }
        ClientRole::Operator => {
            version >= Version::V0_3 && *name == AVAILABILITY || extension(name)
        }
        ClientRole::Observer => extension(name),
        ClientRole::Session => false,
    };
    let set: BTreeSet<&str> = offered
        .iter()
        .map(|c| c.0.as_str())
        .filter(accepted)
        .collect();
    set.into_iter()
        .filter_map(|name| name.parse().ok().map(Str))
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    Operator,
    Driver,
    Session,
    Observer,
}

impl ClientRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            ClientRole::Operator => "operator",
            ClientRole::Driver => "driver",
            ClientRole::Session => "session",
            ClientRole::Observer => "observer",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloParams {
    pub versions: Vec<Str<Version>>,
    pub role: ClientRole,
    pub capabilities: Vec<Str<CapabilityName>>,
    pub client_nonce: Bytes32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloResult {
    pub version: Str<Version>,
    pub kernel_instance_id: Str<KernelInstanceId>,
    pub node_id: Str<NodeId>,
    pub server_nonce: Bytes32,
    pub capabilities: Vec<Str<CapabilityName>>,
    pub max_frame: u32,
    pub proof: Bytes32,
}

/// `auth` params: a bearer token, or the reserved Delegated form that 0.1 answers
/// with `unsupported_credential` (SPEC §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AuthParams {
    Token(TokenCredential),
    Delegated(DelegatedCredential),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenCredential {
    pub token: Bytes32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedCredential {
    pub delegated: Delegated,
}

impl std::fmt::Debug for DelegatedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DelegatedCredential(<redacted>)")
    }
}

/// An opaque Delegated credential: 1–8192 code points, no U+0000.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Delegated(String);

impl Delegated {
    pub const MAX_CHARS: usize = 8192;
}

impl TryFrom<String> for Delegated {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        let chars = value.chars().count();
        if chars == 0 || chars > Self::MAX_CHARS || value.contains('\0') {
            return Err("invalid delegated credential");
        }
        Ok(Self(value))
    }
}

impl From<Delegated> for String {
    fn from(value: Delegated) -> Self {
        value.0
    }
}

impl std::fmt::Debug for Delegated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Delegated(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Operator,
    Driver,
    /// 0.2 only (SPEC §13.2).
    Observer,
    /// A session credential (SPEC §15.3), served from 0.3 until 0.4 is negotiated
    /// (H1-7).
    Session,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub kind: PrincipalKind,
    /// `op_…` for operators, `drv_…` for drivers, `obs_…` for observers.
    pub id: String,
    /// The `op_…` an observer was created under (SPEC §13.2); absent for operators
    /// and drivers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    /// A session principal's Swarm, member and session (`auth.result_session`);
    /// absent for every other kind.
    #[serde(
        default,
        deserialize_with = "crate::text::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub swarm_id: Option<Str<SwarmId>>,
    #[serde(
        default,
        deserialize_with = "crate::text::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub member_id: Option<Str<MemberId>>,
    #[serde(
        default,
        deserialize_with = "crate::text::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub session: Option<crate::wire::SessionRef>,
}

impl Principal {
    /// An operator, driver or observer principal (no session fields).
    pub fn new(kind: PrincipalKind, id: String, operator: Option<String>) -> Self {
        Self {
            kind,
            id,
            operator,
            swarm_id: None,
            member_id: None,
            session: None,
        }
    }

    /// Validates that `id` has the prefix matching `kind`, and that exactly a
    /// session principal carries its Swarm, member and session.
    pub fn is_valid(&self) -> bool {
        let session_fields = [
            self.swarm_id.is_some(),
            self.member_id.is_some(),
            self.session.is_some(),
        ];
        match (self.kind, &self.operator) {
            (PrincipalKind::Session, None) => {
                session_fields.iter().all(|f| *f) && CredentialId::parse(&self.id).is_ok()
            }
            _ if session_fields.iter().any(|f| *f) => false,
            (PrincipalKind::Operator, None) => OperatorId::parse(&self.id).is_ok(),
            (PrincipalKind::Driver, None) => DriverId::parse(&self.id).is_ok(),
            (PrincipalKind::Observer, Some(op)) => {
                ObserverId::parse(&self.id).is_ok() && OperatorId::parse(op).is_ok()
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthResult {
    pub principal: Principal,
    pub scopes: Vec<Str<SwarmId>>,
}

/// Validation of `hello.params` beyond its types: list sizes and uniqueness.
pub fn validate_hello(params: &HelloParams) -> Result<(), &'static str> {
    if params.versions.is_empty() || params.versions.len() > 16 {
        return Err("versions must have 1-16 entries");
    }
    if params.capabilities.len() > 32 {
        return Err("at most 32 capabilities");
    }
    let unique_versions: BTreeSet<_> = params.versions.iter().collect();
    let unique_caps: BTreeSet<_> = params.capabilities.iter().map(|c| &c.0).collect();
    if unique_versions.len() != params.versions.len()
        || unique_caps.len() != params.capabilities.len()
    {
        return Err("versions and capabilities must be unique");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a transcript item is too long to encode")]
pub struct TranscriptError;

struct Transcript(Vec<u8>);

impl Transcript {
    fn item(&mut self, bytes: &[u8]) -> Result<(), TranscriptError> {
        let len = u32::try_from(bytes.len()).map_err(|_| TranscriptError)?;
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn list<T: fmt::Display>(&mut self, items: &[T]) -> Result<(), TranscriptError> {
        let count = u32::try_from(items.len()).map_err(|_| TranscriptError)?;
        self.0.extend_from_slice(&count.to_be_bytes());
        for item in items {
            self.item(item.to_string().as_bytes())?;
        }
        Ok(())
    }
}

/// The exact transcript bytes of SPEC §5. Every string is in its canonical wire form;
/// parsing rejects non-canonical forms, so "as sent" and "as parsed" coincide.
pub fn transcript(hello: &HelloParams, result: &HelloResult) -> Result<Vec<u8>, TranscriptError> {
    let mut t = Transcript(Vec::with_capacity(512));
    t.item(PROOF_LABEL.as_bytes())?;
    t.item(&hello.client_nonce.0)?;
    t.item(&result.server_nonce.0)?;
    t.item(result.version.0.to_string().as_bytes())?;
    t.item(result.kernel_instance_id.0.to_string().as_bytes())?;
    t.item(result.node_id.0.to_string().as_bytes())?;
    t.item(hello.role.as_str().as_bytes())?;
    t.list(&hello.versions)?;
    t.list(&hello.capabilities)?;
    t.list(&result.capabilities)?;
    t.0.extend_from_slice(&result.max_frame.to_be_bytes());
    Ok(t.0)
}

/// HMAC accepts keys of any length, so construction cannot fail in practice; the
/// `Option` keeps that unproven fact out of a panic path.
fn mac(secret: &[u8; 32], transcript: &[u8]) -> Option<Hmac<Sha256>> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret).ok()?;
    mac.update(transcript);
    Some(mac)
}

/// `HMAC-SHA256(discovery_secret, transcript)`; `None` only if HMAC construction failed.
pub fn proof(secret: &[u8; 32], transcript: &[u8]) -> Option<[u8; 32]> {
    mac(secret, transcript).map(|mac| mac.finalize().into_bytes().into())
}

/// Constant-time verification of a proof.
pub fn verify_proof(secret: &[u8; 32], transcript: &[u8], proof: &[u8; 32]) -> bool {
    mac(secret, transcript).is_some_and(|mac| mac.verify_slice(proof).is_ok())
}

/// Why the client refuses the kernel's `hello` result (SPEC §5 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ClientVerifyError {
    #[error("kernel instance does not match the discovery file")]
    Instance,
    #[error("kernel selected a version the client did not offer")]
    Version,
    #[error("kernel proof is invalid")]
    Proof,
    #[error(transparent)]
    Transcript(#[from] TranscriptError),
}

/// The client's checks, in the SPEC order, before it may send any credential.
pub fn client_verify(
    hello: &HelloParams,
    result: &HelloResult,
    discovery_instance: KernelInstanceId,
    discovery_secret: &[u8; 32],
) -> Result<(), ClientVerifyError> {
    if result.kernel_instance_id.0 != discovery_instance {
        return Err(ClientVerifyError::Instance);
    }
    if !hello.versions.iter().any(|v| v.0 == result.version.0) {
        return Err(ClientVerifyError::Version);
    }
    let bytes = transcript(hello, result)?;
    if verify_proof(discovery_secret, &bytes, &result.proof.0) {
        Ok(())
    } else {
        Err(ClientVerifyError::Proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello() -> HelloParams {
        HelloParams {
            versions: vec![Str("0.1".parse().unwrap())],
            role: ClientRole::Driver,
            capabilities: vec![
                Str("occupancy".parse().unwrap()),
                Str("idempotent_deliver".parse().unwrap()),
            ],
            client_nonce: Bytes32([1; 32]),
        }
    }

    fn result(secret: &[u8; 32], hello: &HelloParams) -> HelloResult {
        let mut r = HelloResult {
            version: Str(Version::V0_1),
            kernel_instance_id: Str(KernelInstanceId::from_u128(7)),
            node_id: Str(NodeId::from_u128(9)),
            server_nonce: Bytes32([2; 32]),
            capabilities: negotiate_capabilities(hello.role, Version::V0_1, &hello.capabilities),
            max_frame: 1_048_576,
            proof: Bytes32([0; 32]),
        };
        r.proof = Bytes32(proof(secret, &transcript(hello, &r).unwrap()).unwrap());
        r
    }

    #[test]
    fn versions_parse_canonically_and_select_the_highest_common() {
        assert_eq!("0.1".parse::<Version>(), Ok(Version::V0_1));
        for bad in [
            "01.1", "0.01", "1", "1.2.3", "a.b", "10000.0", "-1.0", " 0.1", "",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad}");
        }
        let v = |s: &str| s.parse::<Version>().unwrap();
        assert_eq!(
            select_version(&[v("0.1"), v("0.2"), v("1.0")], &[v("0.1"), v("0.2")]),
            Some(v("0.2"))
        );
        assert_eq!(select_version(&[v("2.0")], &[v("0.1")]), None);
        assert!(v("0.10") > v("0.9"), "numeric, not lexical");
    }

    #[test]
    fn idempotent_lifecycle_only_in_0_3() {
        let offered: Vec<Str<CapabilityName>> = ["idempotent_lifecycle", "lifecycle"]
            .iter()
            .map(|s| Str(s.parse().unwrap()))
            .collect();
        let names = |v: Version| -> Vec<String> {
            negotiate_capabilities(ClientRole::Driver, v, &offered)
                .iter()
                .map(|c| c.0.to_string())
                .collect()
        };
        assert_eq!(names(Version::V0_2), ["lifecycle"]);
        assert_eq!(names(Version::V0_3), ["idempotent_lifecycle", "lifecycle"]);
    }

    #[test]
    fn availability_is_for_drivers_and_operators_from_0_3() {
        let offered: Vec<Str<CapabilityName>> = ["occupancy", "availability"]
            .iter()
            .map(|s| Str(s.parse().unwrap()))
            .collect();
        let names = |role: ClientRole, v: Version| -> Vec<String> {
            negotiate_capabilities(role, v, &offered)
                .iter()
                .map(|c| c.0.to_string())
                .collect()
        };
        assert_eq!(
            names(ClientRole::Driver, Version::V0_3),
            ["availability", "occupancy"]
        );
        assert_eq!(names(ClientRole::Operator, Version::V0_3), ["availability"]);
        assert_eq!(names(ClientRole::Driver, Version::V0_2), ["occupancy"]);
        for (role, v) in [
            (ClientRole::Operator, Version::V0_2),
            (ClientRole::Observer, Version::V0_3),
            (ClientRole::Session, Version::V0_3),
        ] {
            assert!(names(role, v).is_empty(), "{role:?} {v}");
        }
    }

    #[test]
    fn capabilities_are_filtered_sorted_and_driver_only() {
        let offered: Vec<Str<CapabilityName>> = [
            "occupancy",
            "consumed",
            "ack",
            "zzz-unknown",
            "withdraw",
            "ack",
        ]
        .iter()
        .map(|s| Str(s.parse().unwrap()))
        .collect();
        let echoed: Vec<String> =
            negotiate_capabilities(ClientRole::Driver, Version::V0_2, &offered)
                .iter()
                .map(|c| c.0.to_string())
                .collect();
        assert_eq!(echoed, ["ack", "occupancy"]);
        assert!(negotiate_capabilities(ClientRole::Operator, Version::V0_3, &offered).is_empty());
    }

    #[test]
    fn transcript_layout_is_exact() {
        let h = hello();
        let r = result(&[3; 32], &h);
        let t = transcript(&h, &r).unwrap();
        let mut expected = Vec::new();
        let f = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend_from_slice(&u32::try_from(b.len()).unwrap().to_be_bytes());
            out.extend_from_slice(b);
        };
        f(&mut expected, PROOF_LABEL.as_bytes());
        f(&mut expected, &[1; 32]);
        f(&mut expected, &[2; 32]);
        f(&mut expected, b"0.1");
        f(
            &mut expected,
            KernelInstanceId::from_u128(7).to_string().as_bytes(),
        );
        f(&mut expected, NodeId::from_u128(9).to_string().as_bytes());
        f(&mut expected, b"driver");
        expected.extend_from_slice(&1u32.to_be_bytes());
        f(&mut expected, b"0.1");
        expected.extend_from_slice(&2u32.to_be_bytes());
        f(&mut expected, b"occupancy");
        f(&mut expected, b"idempotent_deliver");
        expected.extend_from_slice(&2u32.to_be_bytes());
        f(&mut expected, b"idempotent_deliver");
        f(&mut expected, b"occupancy");
        expected.extend_from_slice(&1_048_576u32.to_be_bytes());
        assert_eq!(t, expected);
    }

    #[test]
    fn client_accepts_the_real_kernel_and_rejects_every_tampering() {
        let secret = [3u8; 32];
        let h = hello();
        let good = result(&secret, &h);
        let instance = KernelInstanceId::from_u128(7);
        assert_eq!(client_verify(&h, &good, instance, &secret), Ok(()));
        assert_eq!(
            client_verify(&h, &good, KernelInstanceId::from_u128(8), &secret),
            Err(ClientVerifyError::Instance)
        );
        assert_eq!(
            client_verify(&h, &good, instance, &[4; 32]),
            Err(ClientVerifyError::Proof),
            "squatter without the secret"
        );

        let tampered: Vec<HelloResult> = vec![
            HelloResult {
                server_nonce: Bytes32([9; 32]),
                ..good.clone()
            },
            HelloResult {
                node_id: Str(NodeId::from_u128(10)),
                ..good.clone()
            },
            HelloResult {
                capabilities: vec![],
                ..good.clone()
            },
            HelloResult {
                max_frame: 16_384,
                ..good.clone()
            },
        ];
        for r in tampered {
            assert_eq!(
                client_verify(&h, &r, instance, &secret),
                Err(ClientVerifyError::Proof),
                "{r:?}"
            );
        }
        let downgraded = HelloResult {
            version: Str("0.0".parse().unwrap()),
            ..good.clone()
        };
        assert_eq!(
            client_verify(&h, &downgraded, instance, &secret),
            Err(ClientVerifyError::Version)
        );
        // A different client nonce or role invalidates the proof (no replay).
        let other = HelloParams {
            client_nonce: Bytes32([5; 32]),
            ..h.clone()
        };
        assert_eq!(
            client_verify(&other, &good, instance, &secret),
            Err(ClientVerifyError::Proof)
        );
        let as_operator = HelloParams {
            role: ClientRole::Operator,
            ..h
        };
        assert_eq!(
            client_verify(&as_operator, &good, instance, &secret),
            Err(ClientVerifyError::Proof)
        );
    }

    #[test]
    fn hello_validation() {
        let mut h = hello();
        assert_eq!(validate_hello(&h), Ok(()));
        h.versions.push(h.versions[0]);
        assert!(validate_hello(&h).is_err());
        let json = r#"{"versions":["0.1"],"role":"driver","capabilities":[],"client_nonce":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","x":1}"#;
        assert!(
            serde_json::from_str::<HelloParams>(json).is_err(),
            "unknown member"
        );
    }

    #[test]
    fn principals_match_their_kind() {
        let op = Principal::new(
            PrincipalKind::Operator,
            OperatorId::from_u128(1).to_string(),
            None,
        );
        assert!(op.is_valid());
        let wrong = Principal::new(
            PrincipalKind::Driver,
            OperatorId::from_u128(1).to_string(),
            None,
        );
        assert!(!wrong.is_valid());
    }
}
