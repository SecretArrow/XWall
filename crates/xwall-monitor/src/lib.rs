//! XWall resource monitor.
//!
//! Samples per-process CPU, memory, disk and network counters and merges
//! them with the app database. The sampling engine is pure Rust
//! (`sysinfo` runs on all platforms), so it is unit-testable on Linux CI.

pub mod aggregate;
pub mod sampler;

pub use aggregate::*;
pub use sampler::*;
