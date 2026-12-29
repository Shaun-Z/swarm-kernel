//! `config.json` (SPEC §12.1): I-JSON with `"format": 1`, holding only the
//! configurable defaults named in §7.1 and §8. An unknown member or format refuses
//! start. Absent means every default.

use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value};
use swarm_kernel_core::traits::QueueLimits;
use swarm_kernel_proto::frame::{MAX_FRAME, PRE_AUTH_MAX_FRAME};
use swarm_kernel_server::Config;
use swarm_kernel_transport::Limits;

/// Smallest idempotency window: the longest `expiry_minutes` a policy may set.
const MIN_WINDOW_MS: u64 = 10_080 * 60_000;
const DAY_MS: u64 = 86_400_000;

/// The settings `serve` runs with.
#[derive(Debug)]
pub struct Settings {
    pub config: Config,
    pub limits: Limits,
    pub max_frame: u32,
}

const MEMBERS: [&str; 22] = [
    "format",
    "per_sender",
    "per_recipient",
    "per_swarm",
    "per_kernel",
    "retry_after_ms",
    "lease_ttl_ms",
    "idempotency_window_days",
    "retention_days",
    "handshake_deadline_ms",
    "unauthenticated_connections",
    "authenticated_connections",
    "in_flight_requests",
    "request_queue",
    "outbound_queue_bytes",
    "write_stall_ms",
    "close_deadline_ms",
    "drain_deadline_ms",
    "max_frame",
    "retention_batch",
    "capability_check_burst",
    "capability_check_per_minute",
];

/// Reads `<home>/config.json` if present.
pub fn load(home: &Path, base: Config) -> Result<Settings, String> {
    let path = home.join(super::home::CONFIG_FILE);
    let map = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Map::new(),
        Err(_) => return Err("config.json cannot be read".into()),
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            return Err("config.json is not a regular file".into());
        }
        Ok(m) if m.len() > 65_536 => return Err("config.json is too large".into()),
        Ok(m) if writable_by_others(&m) => {
            return Err("config.json is writable by group or other".into());
        }
        Ok(_) => {
            let bytes = std::fs::read(&path).map_err(|_| "cannot read config.json")?;
            swarm_kernel_proto::strict::check(&bytes).map_err(|_| "config.json is not I-JSON")?;
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(Value::Object(map)) => map,
                _ => return Err("config.json is not a JSON object".into()),
            }
        }
    };
    parse(&map, base)
}

/// `config.json` is trusted input: refuse one that others could have written.
#[cfg(unix)]
fn writable_by_others(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

#[cfg(not(unix))]
fn writable_by_others(_meta: &std::fs::Metadata) -> bool {
    false
}

fn parse(map: &Map<String, Value>, mut config: Config) -> Result<Settings, String> {
    if let Some(unknown) = map.keys().find(|k| !MEMBERS.contains(&k.as_str())) {
        return Err(format!("config.json: unknown member {unknown}"));
    }
    if !map.is_empty() && map.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("config.json: format must be 1".into());
    }
    let num = |k: &str| -> Result<Option<u64>, String> {
        match map.get(k) {
            None => Ok(None),
            Some(v) => v
                .as_u64()
                .filter(|n| *n > 0)
                .map(Some)
                .ok_or(format!("config.json: {k} must be a positive integer")),
        }
    };
    let small = |k: &str| -> Result<Option<u32>, String> {
        num(k)?
            .map(|n| u32::try_from(n).map_err(|_| format!("config.json: {k} is too large")))
            .transpose()
    };
    let size = |k: &str| -> Result<Option<usize>, String> {
        num(k)?
            .map(|n| usize::try_from(n).map_err(|_| format!("config.json: {k} is too large")))
            .transpose()
    };
    let ms =
        |k: &str| -> Result<Option<Duration>, String> { Ok(num(k)?.map(Duration::from_millis)) };
    let mut limits = Limits::default();
    if let Some(v) = small("per_sender")? {
        config.queue.per_sender = v;
    }
    if let Some(v) = small("per_recipient")? {
        config.queue.per_recipient = v;
    }
    if let Some(v) = small("per_swarm")? {
        if v > QueueLimits::MAX_PER_SWARM {
            return Err(format!(
                "config.json: per_swarm must be at most {} (the hand-back delivery cap)",
                QueueLimits::MAX_PER_SWARM
            ));
        }
        config.queue.per_swarm = v;
    }
    if let Some(v) = small("per_kernel")? {
        config.queue.per_kernel = v;
    }
    // SPEC §14.11 (Lead rulings #1693 D2, #1699): the capability.check budget per
    // (principal, Swarm); out-of-range values refuse start.
    if let Some(v) = small("capability_check_burst")? {
        config.capability_check.burst = v;
    }
    if let Some(v) = small("capability_check_per_minute")? {
        config.capability_check.per_minute = v;
    }
    if !config.capability_check.is_valid() {
        return Err(format!(
            "config.json: capability_check_burst must be 1-{} and capability_check_per_minute 1-{}",
            swarm_kernel_server::rate::CheckRate::MAX_BURST,
            swarm_kernel_server::rate::CheckRate::MAX_PER_MINUTE
        ));
    }
    if let Some(v) = num("retry_after_ms")? {
        config.busy_retry_after_ms = v;
        limits.retry_after_ms = v;
    }
    if let Some(v) = num("lease_ttl_ms")? {
        config.lease_ttl_ms = v;
    }
    if let Some(days) = num("idempotency_window_days")? {
        let window = days.saturating_mul(DAY_MS);
        if window < MIN_WINDOW_MS {
            return Err("config.json: idempotency_window_days must be at least 7".into());
        }
        config.idempotency_window_ms = window;
    }
    if let Some(days) = num("retention_days")? {
        config.retention_ms = Some(days.saturating_mul(DAY_MS));
    }
    if let Some(v) = num("retention_batch")? {
        config.retention_batch = v;
    }
    if let Some(v) = ms("handshake_deadline_ms")? {
        limits.handshake_deadline = v;
    }
    if let Some(v) = size("unauthenticated_connections")? {
        limits.unauthenticated = v;
    }
    if let Some(v) = size("authenticated_connections")? {
        // Below that an operator and a driver could not be connected at the same time.
        if v < Limits::FEWEST_CONNECTIONS {
            return Err(format!(
                "config.json: authenticated_connections must be at least {}",
                Limits::FEWEST_CONNECTIONS
            ));
        }
        limits.authenticated = v;
    }
    if let Some(v) = size("in_flight_requests")? {
        limits.in_flight = v;
    }
    if let Some(v) = size("request_queue")? {
        limits.queue = v;
    }
    if limits.queue / 2 < limits.authenticated {
        return Err(
            "config.json: request_queue must be at least twice authenticated_connections".into(),
        );
    }
    if let Some(v) = size("outbound_queue_bytes")? {
        limits.outbound_bytes = v;
    }
    if let Some(v) = ms("write_stall_ms")? {
        limits.write_stall = v;
    }
    if let Some(v) = ms("close_deadline_ms")? {
        limits.close_deadline = v;
    }
    if let Some(v) = ms("drain_deadline_ms")? {
        limits.drain_deadline = v;
    }
    let max_frame = small("max_frame")?.unwrap_or(MAX_FRAME);
    if !(PRE_AUTH_MAX_FRAME..=MAX_FRAME).contains(&max_frame) {
        return Err("config.json: max_frame must be 16384-1048576".into());
    }
    config.max_frame = usize::try_from(max_frame).map_err(|_| "max_frame")?;
    // The outbound queue is never below two frames (SPEC §8).
    let two = config.max_frame.saturating_mul(2);
    limits.outbound_bytes = limits.outbound_bytes.max(two);
    Ok(Settings {
        config,
        limits,
        max_frame,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use swarm_kernel_core::ids::NodeId;

    fn p(v: Value) -> Result<Settings, String> {
        parse(v.as_object().unwrap(), Config::new(NodeId::from_u128(1)))
    }

    #[test]
    fn defaults_and_overrides() {
        let s = p(serde_json::json!({})).unwrap();
        assert_eq!(s.max_frame, MAX_FRAME);
        let s = p(serde_json::json!({"format": 1, "per_sender": 5, "retention_days": 30})).unwrap();
        assert_eq!(s.config.queue.per_sender, 5);
        assert_eq!(s.config.retention_ms, Some(30 * DAY_MS));
    }

    /// The limits for a client that does not read (SPEC §8).
    #[test]
    fn the_limits_of_a_client_that_does_not_read() {
        let limits = |v: serde_json::Value| {
            p(v).map(|s| {
                (
                    s.limits.write_stall.as_millis(),
                    s.limits.close_deadline.as_millis(),
                )
            })
        };
        let of = |stall: serde_json::Value, close: serde_json::Value| serde_json::json!({"format": 1, "write_stall_ms": stall, "close_deadline_ms": close});
        assert_eq!(
            limits(serde_json::json!({"format": 1})),
            Ok((30_000, 5_000))
        );
        assert_eq!(limits(of(7.into(), 8.into())), Ok((7, 8)));
        assert!(limits(of(0.into(), 8.into())).is_err());
        assert!(limits(of(7.into(), 0.into())).is_err());
    }

    /// Only a file that is not there gives the defaults. Here the look-up fails for another reason:
    /// the home is no directory.
    #[cfg(unix)]
    #[test]
    fn a_config_file_that_cannot_be_looked_up_is_not_a_missing_one() {
        let base = || Config::new(NodeId::from_u128(1));
        let home = std::env::temp_dir().join(format!("skl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        assert!(load(&home, base()).is_ok());
        let file = home.join("file");
        std::fs::write(&file, "").unwrap();
        let refused = load(&file, base()).err();
        std::fs::remove_dir_all(&home).unwrap();
        assert_eq!(refused.as_deref(), Some("config.json cannot be read"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_config_file_writable_by_others() {
        use std::os::unix::fs::PermissionsExt;
        let home = std::env::temp_dir().join(format!("skc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let path = home.join("config.json");
        std::fs::write(&path, br#"{"format": 1}"#).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert!(load(&home, Config::new(NodeId::from_u128(1))).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&home, Config::new(NodeId::from_u128(1))).is_ok());
        std::fs::remove_dir_all(&home).unwrap();
    }

    /// One place is kept for operators, so with 2 a driver could not connect beside one.
    #[test]
    fn fewer_than_three_connections_are_refused() {
        let with = |n: u64| p(serde_json::json!({"format": 1, "authenticated_connections": n}));
        assert_eq!(with(3).unwrap().limits.authenticated, 3);
        for n in [1, 2] {
            assert_eq!(
                with(n).unwrap_err(),
                "config.json: authenticated_connections must be at least 3"
            );
        }
    }

    #[test]
    fn request_queue_has_at_least_two_places_per_authenticated_connection() {
        let with = |connections, queue| {
            p(serde_json::json!({
                "format": 1, "authenticated_connections": connections, "request_queue": queue
            }))
        };
        assert_eq!(with(3, 6).unwrap().limits.queue, 6);
        for (connections, queue) in [(3, 5), (64, 4), (2048, 1024)] {
            assert_eq!(
                with(connections, queue).unwrap_err(),
                "config.json: request_queue must be at least twice authenticated_connections"
            );
        }
    }

    #[test]
    fn refuses_unknown_members_formats_and_bad_values() {
        assert!(p(serde_json::json!({"format": 2})).is_err());
        assert!(p(serde_json::json!({"format": 1, "colour": "red"})).is_err());
        // It went with the restart grace period (ADR 261208-034151, section 5): no alias.
        let old = p(serde_json::json!({"format": 1, "restart_grace_ms": 60_000}));
        assert_eq!(
            old.unwrap_err(),
            "config.json: unknown member restart_grace_ms"
        );
        assert!(p(serde_json::json!({"per_sender": 5})).is_err());
        assert!(p(serde_json::json!({"format": 1, "per_sender": 0})).is_err());
        assert!(p(serde_json::json!({"format": 1, "idempotency_window_days": 3})).is_err());
        assert!(p(serde_json::json!({"format": 1, "max_frame": 100})).is_err());
        // per_swarm may be lowered, never raised above the hand-back delivery cap.
        assert!(p(serde_json::json!({"format": 1, "per_swarm": 4_097})).is_err());
        assert_eq!(
            p(serde_json::json!({"format": 1, "per_swarm": 4_096}))
                .unwrap()
                .config
                .queue
                .per_swarm,
            4_096
        );
        // capability.check budget (P3-11b): defaults 60 / 10, bounds 1-10,000 and
        // 1-6,000; zero, out of range or too large refuses start.
        let rate = |v: serde_json::Value| p(v).map(|s| s.config.capability_check);
        let d = rate(serde_json::json!({"format": 1})).unwrap();
        assert_eq!((d.burst, d.per_minute), (60, 10));
        let set = rate(
            serde_json::json!({"format": 1, "capability_check_burst": 10_000,
            "capability_check_per_minute": 6_000}),
        )
        .unwrap();
        assert_eq!((set.burst, set.per_minute), (10_000, 6_000));
        for bad in [
            serde_json::json!({"format": 1, "capability_check_burst": 0}),
            serde_json::json!({"format": 1, "capability_check_burst": 10_001}),
            serde_json::json!({"format": 1, "capability_check_per_minute": 0}),
            serde_json::json!({"format": 1, "capability_check_per_minute": 6_001}),
            serde_json::json!({"format": 1, "capability_check_per_minute": 4_294_967_296_u64}),
            serde_json::json!({"format": 1, "capability_check_burst": "60"}),
        ] {
            assert!(rate(bad).is_err());
        }
    }
}
