//! What the extension keeps with the authority of a registered Swarm (SPEC §15.12). A created
//! Swarm has no row here. A registered one without its row is damage.

use rusqlite::{Connection, Row, params};
use swarm_kernel_core::authority::PlacementOrigin;
use swarm_kernel_core::ext_paseo::switch::{NativeMode, Placement, Registration, SwitchState};
use swarm_kernel_core::ids::SwarmId;
use swarm_kernel_core::traits::StoreError;

use super::intents::{placement_columns, placement_from};
use crate::authority::ranged;
use crate::codec::{corrupt, int, sql_err};

/// What [`state_from`] reads, in a query that joins `paseo_swarms` to `swarm_authority`.
pub(crate) const STATE_COLUMNS: &str = "native_mode, mode_revision, placement_project, \
    placement_workspace, placed_by, registration_project, registration_workspace, \
    registration_title, registration_revision";

/// The state in the [`STATE_COLUMNS`] from `at` on, without the open switch. `None`: no row.
pub(crate) fn state_from(
    r: &Row<'_>,
    at: usize,
) -> rusqlite::Result<Result<Option<SwitchState>, StoreError>> {
    let col = |i: usize| at.saturating_add(i);
    let Some(mode) = r.get::<_, Option<String>>(at)? else {
        return Ok(Ok(None));
    };
    let revision = r.get(col(1))?;
    let place = (r.get(col(2))?, r.get(col(3))?, r.get::<_, String>(col(4))?);
    let refs: [String; 3] = [r.get(col(5))?, r.get(col(6))?, r.get(col(7))?];
    let registration_revision = r.get(col(8))?;
    Ok((|| {
        let (placement, placed_by) = placement_from(place.0, place.1, &place.2)?.unzip();
        let registration_revision = ranged(registration_revision)?;
        let given = registration_revision > 0;
        if refs.iter().any(|part| part.is_empty() == given) {
            return Err(corrupt());
        }
        let [project_ref, workspace_ref, team_title] = refs;
        Ok(Some(SwitchState {
            native_mode: NativeMode::parse(&mode).ok_or_else(corrupt)?,
            mode_revision: ranged(revision)?,
            placement,
            placed_by,
            transition: None,
            registration: given.then_some(Registration {
                project_ref,
                workspace_ref,
                team_title,
            }),
            registration_revision,
        }))
    })())
}

/// Inserts the row of a registered Swarm, in the transaction that registers it.
pub(crate) fn insert(tx: &Connection, swarm: &SwarmId, s: &SwitchState) -> Result<(), StoreError> {
    let [project, workspace, by] = placement_columns(s.placement.as_ref().zip(s.placed_by));
    let refs = s.registration.as_ref().map_or([""; 3], |g| {
        [&g.project_ref, &g.workspace_ref, &g.team_title].map(String::as_str)
    });
    tx.execute(
        &format!(
            "INSERT INTO paseo_swarms (swarm_id, {STATE_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"
        ),
        params![
            swarm.to_string(),
            s.native_mode.as_str(),
            int(s.mode_revision)?,
            project,
            workspace,
            by,
            refs[0],
            refs[1],
            refs[2],
            int(s.registration_revision)?,
        ],
    )
    .map_err(|e| sql_err(&e))
    .map(drop)
}

/// Exactly one row changed; without one the Swarm lost its row.
fn one(changed: rusqlite::Result<usize>) -> Result<(), StoreError> {
    match changed.map_err(|e| sql_err(&e))? {
        1 => Ok(()),
        _ => Err(corrupt()),
    }
}

/// Stores what a switch leaves.
pub(crate) fn set_mode(
    tx: &Connection,
    swarm: &SwarmId,
    mode: NativeMode,
    revision: u64,
) -> Result<(), StoreError> {
    one(tx.execute(
        "UPDATE paseo_swarms SET native_mode = ?2, mode_revision = ?3 WHERE swarm_id = ?1",
        params![swarm.to_string(), mode.as_str(), int(revision)?],
    ))
}

/// Stores the current placement.
pub(crate) fn set_placement(
    tx: &Connection,
    swarm: &SwarmId,
    place: &Placement,
    by: PlacementOrigin,
) -> Result<(), StoreError> {
    let [project, workspace, by] = placement_columns(Some((place, by)));
    one(tx.execute(
        "UPDATE paseo_swarms SET placement_project = ?2, placement_workspace = ?3,
           placed_by = ?4 WHERE swarm_id = ?1",
        params![swarm.to_string(), project, workspace, by],
    ))
}
