// Purpose: Public module exports for `geometerdb-core` (pure deterministic kernel).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel; zero I/O, network, clocks, or unseeded RNG).

pub mod acl;
pub mod action;
pub mod authority;
pub mod bitemporal;
pub mod epistemic;
pub mod guard;
pub mod incremental_snapshot;
pub mod jcs;
pub mod poison;
pub mod ppr;
pub mod receipt;
pub mod rules;
pub mod snapshot;
pub mod task;
pub mod taxonomy;
pub mod verify_types;
