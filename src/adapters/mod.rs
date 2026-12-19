//! Device adapters. Read-only probes are used by scans; mutating methods are only reachable
//! through ops::control / ops::node_* which enforce access policies and dry-run by default.
pub mod deako;
pub mod govee;
pub mod node;
pub mod roku;
pub mod ssh;
