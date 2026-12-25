//! The columns of an intent that belong to the extension (SPEC §15.12): the pair of a
//! placement, and what `workspace` and `publish` carry.

use swarm_kernel_core::authority::{PlacementOrigin, PlacementRecord};
use swarm_kernel_core::ext_paseo::plan::IntentPart;
use swarm_kernel_core::ext_paseo::switch::Placement;
use swarm_kernel_core::leaked::Placed;
use swarm_kernel_core::traits::StoreError;

use crate::authority::origin_from;
use crate::codec::corrupt;
use crate::lifecycle::bytes32;

/// The pair of a registered Swarm, or the opaque text of a created one. Never both.
pub(crate) fn placement_from(
    project: Option<String>,
    workspace: Option<String>,
    opaque: Option<String>,
    by: Option<String>,
) -> Result<Option<PlacementRecord>, StoreError> {
    let by = origin_from(by)?;
    match (project, workspace, opaque) {
        (Some(project_ref), Some(workspace_ref), None) => {
            let place = Placement {
                project_ref,
                workspace_ref,
            };
            Ok(Some(PlacementRecord::Paseo(place, by)))
        }
        (None, None, opaque) if by.is_none() => Ok(opaque.map(PlacementRecord::Opaque)),
        _ => Err(corrupt()),
    }
}

/// The columns that [`placement_from`] reads.
pub(crate) fn placement_columns(p: Option<&PlacementRecord>) -> [Option<String>; 4] {
    match p {
        None => [const { None }; 4],
        Some(PlacementRecord::Paseo(p, by)) => [
            Some(p.project_ref.clone()),
            Some(p.workspace_ref.clone()),
            None,
            by.map(|by| by.to_string()),
        ],
        Some(PlacementRecord::Opaque(text)) => [None, None, Some(text.clone()), None],
    }
}

pub(crate) fn part_from(
    project_ref: Option<String>,
    digest: Option<Vec<u8>>,
) -> Result<IntentPart, StoreError> {
    Ok(IntentPart {
        project_ref,
        publication_digest: digest.map(bytes32).transpose()?,
    })
}

/// The columns that [`placed`] reads.
pub(crate) const PLACED_COLUMNS: &str =
    "placement_project, placement_workspace, placement, placed_by";

/// What the four columns from `at` on say about the placement of an intent: the pair, the
/// text of a created Swarm, and who set the pair.
pub(crate) fn placed(r: &rusqlite::Row<'_>, at: usize) -> Placed {
    let text = |i: usize| r.get::<_, Option<String>>(at.saturating_add(i));
    match (text(0), text(1), text(2), text(3)) {
        (Ok(None), Ok(None), Ok(None), Ok(None)) => Placed::Nowhere,
        (Ok(None), Ok(None), Ok(Some(_)), Ok(None)) => Placed::By(Some(PlacementOrigin::Operator)),
        (Ok(Some(_)), Ok(Some(_)), Ok(None), Ok(Some(by))) => {
            Placed::By(PlacementOrigin::parse(&by))
        }
        _ => Placed::By(None),
    }
}
