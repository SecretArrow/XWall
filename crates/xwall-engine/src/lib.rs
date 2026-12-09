//! XWall firewall engine.
//!
//! On Windows this crate binds the Windows Filtering Platform (WFP) via
//! the `windows` crate and drives the live socket table. On every other
//! platform the crate compiles a deterministic **simulator** with the exact
//! same public API so the domain logic, the Tauri command layer and the
//! whole test suite (unit + e2e) run on Linux CI without a Windows VM.

#[cfg(windows)]
mod wfp_windows;

#[cfg(windows)]
mod conntable_windows;

#[cfg(windows)]
mod netevents_windows;

#[cfg(not(windows))]
mod sim;

/// Public engine facade, uniform across platforms.
#[cfg(windows)]
pub use crate::conntable_windows::ConnectionTable;
#[cfg(windows)]
pub use crate::netevents_windows::NetEventWatcher;
#[cfg(windows)]
pub use crate::wfp_windows::{WfpEngine, WfpError};

#[cfg(not(windows))]
pub use crate::sim::{ConnectionTable, NetEventWatcher, WfpEngine, WfpError};

/// Uniform status snapshot for the UI.
pub mod status {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InstallState {
        Disabled,
        Enabled,
        EnabledTemporary,
    }

    impl InstallState {
        pub fn as_str(self) -> &'static str {
            match self {
                InstallState::Disabled => "disabled",
                InstallState::Enabled => "enabled",
                InstallState::EnabledTemporary => "enabled (temporary)",
            }
        }
    }
}

pub use status::InstallState;
