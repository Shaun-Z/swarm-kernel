//! Member availability (SPEC §14.15) in the step runner: the fixture key
//! `availability` and the expectation `availability`, documented in
//! `vectors_authority`.

use serde_json::{Map, Value, json};
use swarm_kernel_core::availability::{AvailabilityRecord, AvailabilityWrite, ReportRef};
use swarm_kernel_core::ids::{MemberId, SwarmId};
use swarm_kernel_core::traits::{Clock, WallMs};

use crate::backend::FixtureStore;
use crate::harness::{Harness, parse};
use crate::vectors::{Expect, R, check};

/// `member` in the harness Swarm, or `swarm_id/member`.
fn member_of<S: FixtureStore>(h: &Harness<S>, key: &str) -> Result<(SwarmId, MemberId), String> {
    match key.split_once('/') {
        Some((swarm, member)) => Ok((parse(swarm)?, parse(member)?)),
        None => Ok((h.swarm, parse(key)?)),
    }
}

fn record(
    swarm: SwarmId,
    member: MemberId,
    now: WallMs,
    v: &Value,
) -> Result<AvailabilityRecord, String> {
    let e = Expect::new(v)?;
    let uint = |key: &str| -> Result<Option<u64>, String> {
        e.get(key)
            .map(|v| v.as_u64().ok_or(format!("availability {key}")))
            .transpose()
    };
    let record = AvailabilityRecord {
        swarm,
        member,
        epoch: uint("epoch")?.unwrap_or(1),
        state: parse(e.str("state").ok_or("availability state")?)?,
        reason: parse(e.str("reason").unwrap_or("unknown"))?,
        report: e
            .str("report_id")
            .map(|id| -> Result<_, String> {
                Ok(ReportRef {
                    id: parse(id)?,
                    digest: [0; 32],
                })
            })
            .transpose()?,
        since: uint("since_ms")?.map_or(now, WallMs),
        reported_at: uint("reported_at_ms")?.map_or(now, WallMs),
        retry_after_ms: uint("retry_after_ms")?,
        wait_end: uint("wait_end_ms")?.map(WallMs),
        probe: e.str("probe").map(parse).transpose()?,
    };
    e.finish()?;
    Ok(record)
}

/// Seeds `fixture.availability`, with no audit event.
pub(crate) fn seed<S: FixtureStore>(h: &mut Harness<S>, fixture: &Value) -> R {
    let now = h.clock.wall();
    for (key, v) in fixture
        .get("availability")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        let (swarm, member) = member_of(h, key)?;
        let next = record(swarm, member.clone(), now, v)?;
        h.service
            .store_mut()
            .write_availability(AvailabilityWrite {
                swarm,
                member,
                expected: None,
                next: Some(next),
                deadlines: Vec::new(),
                audit: Vec::new(),
                at: now,
            })
            .map_err(|e| format!("fixture availability {key}: {e}"))?;
    }
    Ok(())
}

fn fields(r: &AvailabilityRecord) -> Map<String, Value> {
    let all = json!({
        "state": r.state.as_str(),
        "reason": r.reason.as_str(),
        "epoch": r.epoch,
        "report_id": r.report.as_ref().map(|x| x.id.as_str()),
        "since_ms": r.since.0,
        "reported_at_ms": r.reported_at.0,
        "retry_after_ms": r.retry_after_ms,
        "wait_end_ms": r.wait_end.map(|t| t.0),
        "probe": r.probe.map(|p| p.to_string()),
    });
    match all {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// `{member: partial record | null}` against the stored records; a field named as
/// null must be absent, and an unknown field fails.
pub(crate) fn check_records<S: FixtureStore>(h: &Harness<S>, want: &Value) -> R {
    for (key, w) in want.as_object().ok_or("availability")? {
        let (swarm, member) = member_of(h, key)?;
        let got = h
            .service
            .store()
            .availability(&swarm, &member)
            .map_err(|e| format!("availability {key}: {e}"))?;
        let Some(w) = w.as_object() else {
            if !w.is_null() {
                return Err(format!("availability {key}: neither a record nor null"));
            }
            check(&format!("availability {key}"), got.as_ref(), None)?;
            continue;
        };
        let got = fields(&got.ok_or(format!("availability {key}: no record"))?);
        for (field, v) in w {
            check(
                &format!("availability {key}.{field}"),
                got.get(field),
                Some(v),
            )?;
        }
    }
    Ok(())
}
