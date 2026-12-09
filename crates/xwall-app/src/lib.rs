//! XWall application service crate (no Tauri dependency).

pub mod service;

pub use service::{AppService, DashboardSnapshot, ServiceError, ServiceStatus};
