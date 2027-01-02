//! Which Swarms a timer pass has to look at because of what was written since the last one: a
//! commit can end a member, and those below it end in the next pass (SPEC §14.3). Every write of
//! this store notes its Swarm in [`SqliteStore::write`]; what another process wrote is known by
//! `PRAGMA data_version`, which the commits of this connection do not change.

use std::collections::BTreeSet;

use swarm_kernel_core::traits::{StoreError, Written};

use crate::damage::Of;
use crate::{SqliteStore, points};

/// The commits that change neither a member nor the policy, the authority or the lineage of
/// their Swarm. All others count, also a new one.
const TRAFFIC: [&str; 3] = [points::ADMIT, points::AVAILABILITY, points::AUTHORITY_AUDIT];

#[derive(Debug, Default)]
pub(crate) struct Notes {
    here: Written,
    /// `data_version` at the last question.
    version: Option<i64>,
}

/// What a write at `point` of rows of `of` can have changed.
pub(crate) fn by(point: &str, of: &Of<'_>) -> Written {
    match of {
        Of::Swarm(..) if TRAFFIC.contains(&point) => Written::default(),
        Of::Swarm(swarm, _) => Written::Swarms(BTreeSet::from([**swarm])),
        // A principal or an approval: it can be of any Swarm.
        Of::Nobody(_) | Of::Login(_) => Written::Anywhere,
        // One delivery, credential or window, and what retention removes: no member ends.
        Of::Row(..) | Of::Deliveries(_) | Of::All(_) => Written::default(),
    }
}

impl SqliteStore {
    pub(crate) fn note_written(&mut self, what: Written) {
        self.written.here.add(what);
    }

    /// `ControlStore::take_written`.
    pub(crate) fn written_since(&mut self) -> Written {
        let version = self.data_version().ok();
        let same = version.is_some() && version == self.written.version;
        self.written.version = version;
        let here = std::mem::take(&mut self.written.here);
        if same { here } else { Written::Anywhere }
    }

    fn data_version(&self) -> Result<i64, StoreError> {
        self.conn
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .map_err(|e| crate::sql_err(&e))
    }
}
