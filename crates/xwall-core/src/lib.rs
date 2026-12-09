//! XWall core domain types.
//!
//! Everything in this crate is pure Rust (no Win32 calls) so the whole
//! domain layer — rules parsing, profile persistence, settings, stats
//! aggregation — is unit-testable on any platform, including the Linux
//! CI runners.

pub mod apps;
pub mod history;
pub mod net;
pub mod profile;
pub mod rulefile;
pub mod rules;
pub mod settings;
pub mod stats;

pub use apps::*;
pub use history::*;
pub use net::*;
pub use profile::*;
pub use rulefile::*;
pub use rules::*;
pub use settings::*;
pub use stats::*;
