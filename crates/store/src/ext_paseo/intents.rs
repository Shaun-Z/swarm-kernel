//! The columns of an intent that belong to the extension (SPEC §15.12): the pair of a
//! placement, and what `workspace` and `publish` carry.

use swarm_kernel_core::authority::PlacementRecord;
use swarm_kernel_core::ext_paseo::plan::IntentPart;
use swarm_kernel_core::ext_paseo::switch::Placement;
use swarm_kernel_core::traits::StoreError;

use crate::codec::corrupt;
use crate::lifecycle::bytes32;

/// The pair of a registered Swarm, or the opaque text of a created one. Never both.
pub(crate) fn placement_from(
    project: Option<String>,
    workspace: Option<String>,
    opaque: Option<String>,
) -> Result<Option<PlacementRecord>, StoreError> {
    match (project, workspace, opaque) {
        (Some(project_ref), Some(workspace_ref), None) => {
            Ok(Some(PlacementRecord::Paseo(Placement {
                project_ref,
                workspace_ref,
            })))
        }
        (None, None, opaque) => Ok(opaque.map(PlacementRecord::Opaque)),
        _ => Err(corrupt()),
    }
}

/// The columns that [`placement_from`] reads.
pub(crate) fn placement_columns(p: Option<&PlacementRecord>) -> [Option<&str>; 3] {
    match p {
        None => [None; 3],
        Some(PlacementRecord::Paseo(p)) => [Some(&p.project_ref), Some(&p.workspace_ref), None],
        Some(PlacementRecord::Opaque(text)) => [None, None, Some(text)],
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
