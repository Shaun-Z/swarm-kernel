//! Shadow comparison (SPEC §13): the stage-flow table and the comparator. Both are
//! pure; the methods in `methods::shadow` read and write through the store.

pub mod compare;
pub mod flow;
pub mod lineage;
