//! The part of an intent that belongs to the extension (SPEC §15.12): the pair of a placement,
//! and what `workspace` and `publish` carry. An intent without any has no row here, and the row
//! of the intent says which of the two is right (`has_part`).

use rusqlite::{Connection, Row, params};
use swarm_kernel_core::authority::{PlacementOrigin, PlacementRecord};
use swarm_kernel_core::ext_paseo::plan::IntentPart;
use swarm_kernel_core::ext_paseo::switch::Placement;
use swarm_kernel_core::leaked::Placed;
use swarm_kernel_core::lineage::Intent;
use swarm_kernel_core::traits::StoreError;

use crate::codec::{Flag, corrupt, sql_err};
use crate::lifecycle::bytes32;

/// What [`part_from`] reads, in a query with [`with_parts!`].
pub(crate) const PART_COLUMNS: &str = "paseo_intents.swarm_id, placement_project, \
    placement_workspace, placed_by, project_ref, publication_digest";

/// SQL that adds its part to each row of `intents`, which stands before it. A row that names
/// another Swarm is no part.
macro_rules! with_parts {
    () => {
        " LEFT JOIN paseo_intents USING (intent_id, swarm_id) "
    };
}
pub(crate) use with_parts;

/// The part in the [`PART_COLUMNS`] from `at` on. There is one exactly if the intent `has` it.
pub(crate) fn part_from(
    r: &Row<'_>,
    at: usize,
    has: bool,
) -> rusqlite::Result<Result<(Option<PlacementRecord>, IntentPart), StoreError>> {
    let col = |i: usize| at.saturating_add(i);
    if r.get::<_, Option<String>>(at)?.is_some() != has {
        return Ok(Err(corrupt()));
    }
    if !has {
        return Ok(Ok((None, IntentPart::default())));
    }
    let pair = (r.get(col(1))?, r.get(col(2))?, r.get::<_, String>(col(3))?);
    let project_ref = some(r.get(col(4))?);
    let digest: Vec<u8> = r.get(col(5))?;
    Ok((|| {
        let placement = placement_from(pair.0, pair.1, &pair.2)?;
        let publication_digest = if digest.is_empty() {
            None
        } else {
            Some(bytes32(digest)?)
        };
        if placement.is_none() && project_ref.is_none() && publication_digest.is_none() {
            return Err(corrupt());
        }
        let placement = placement.map(|(place, by)| PlacementRecord::Paseo(place, by));
        Ok((
            placement,
            IntentPart {
                project_ref,
                publication_digest,
            },
        ))
    })())
}

/// An empty text is a stored "none": no name of the protocol is empty.
pub(crate) fn some(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// A placement and who set it, from three columns that are all set or all none.
pub(crate) fn placement_from(
    project_ref: String,
    workspace_ref: String,
    by: &str,
) -> Result<Option<(Placement, PlacementOrigin)>, StoreError> {
    if project_ref.is_empty() && workspace_ref.is_empty() && by.is_empty() {
        return Ok(None);
    }
    if project_ref.is_empty() || workspace_ref.is_empty() {
        return Err(corrupt());
    }
    let place = Placement {
        project_ref,
        workspace_ref,
    };
    Ok(Some((
        place,
        PlacementOrigin::parse(by).ok_or_else(corrupt)?,
    )))
}

/// The columns that [`placement_from`] reads.
pub(crate) fn placement_columns(p: Option<(&Placement, PlacementOrigin)>) -> [String; 3] {
    p.map_or([const { String::new() }; 3], |(p, by)| {
        [
            p.project_ref.clone(),
            p.workspace_ref.clone(),
            by.to_string(),
        ]
    })
}

/// Whether `i` has a part, and the text that `intents` keeps of its placement.
pub(crate) fn columns(i: &Intent) -> (bool, &str) {
    let (pair, opaque) = match &i.placement {
        None => (false, ""),
        Some(PlacementRecord::Paseo(..)) => (true, ""),
        Some(PlacementRecord::Opaque(text)) => (false, text.as_str()),
    };
    (pair || i.ext != IntentPart::default(), opaque)
}

/// Writes the part of `i`, in the transaction that writes the intent. `had`: whether the
/// stored intent has one. An intent that waits for a placement gets its part with it.
pub(crate) fn write(tx: &Connection, i: &Intent, had: bool) -> Result<(), StoreError> {
    if !columns(i).0 {
        return Ok(());
    }
    let place = match &i.placement {
        Some(PlacementRecord::Paseo(place, by)) => Some((place, *by)),
        _ => None,
    };
    let [project, workspace, by] = placement_columns(place);
    let changed = if !had {
        tx.execute(
            "INSERT INTO paseo_intents (intent_id, swarm_id, placement_project, placement_workspace,
               placed_by, project_ref, publication_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                i.intent_id.to_string(),
                i.swarm.to_string(),
                project,
                workspace,
                by,
                i.ext.project_ref.as_deref().unwrap_or_default(),
                i.ext.publication_digest.map_or(Vec::new(), |d| d.to_vec()),
            ],
        )
    } else {
        // Nothing but the placement of an open intent ever changes.
        tx.execute(
            "UPDATE paseo_intents SET placement_project = ?3, placement_workspace = ?4,
               placed_by = ?5 WHERE intent_id = ?1 AND swarm_id = ?2",
            params![
                i.intent_id.to_string(),
                i.swarm.to_string(),
                project,
                workspace,
                by,
            ],
        )
    }
    .map_err(|e| sql_err(&e))?;
    if changed == 1 { Ok(()) } else { Err(corrupt()) }
}

/// What [`placed`] reads, in a query with [`with_parts!`].
pub(crate) const PLACED_COLUMNS: &str = "has_part, placement, paseo_intents.swarm_id, \
    placement_project, placement_workspace, placed_by";

/// Who set the placement of the intent whose [`PLACED_COLUMNS`] start at `at`.
pub(crate) fn placed(r: &Row<'_>, at: usize) -> Placed {
    let text = |i: usize| r.get::<_, String>(at.saturating_add(i)).ok();
    let row = r.get::<_, Option<String>>(at.saturating_add(2));
    let has = r.get::<_, Flag>(at).map(|f| f.0);
    match (has, row.map(|of| of.is_some()), text(1).as_deref()) {
        (Ok(false), Ok(false), Some("")) => Placed::Nowhere,
        (Ok(false), Ok(false), Some(_)) => Placed::By(Some(PlacementOrigin::Operator)),
        (Ok(true), Ok(true), Some("")) => match (text(3), text(4), text(5)) {
            (Some(p), Some(w), Some(by)) => match placement_from(p, w, &by) {
                Ok(None) => Placed::Nowhere,
                Ok(Some((_, by))) => Placed::By(Some(by)),
                Err(_) => Placed::By(None),
            },
            _ => Placed::By(None),
        },
        _ => Placed::By(None),
    }
}
