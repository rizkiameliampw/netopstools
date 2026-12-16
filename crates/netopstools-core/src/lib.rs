//! Core offline-first networking, OUI vendor lookup, encrypted vault, and
//! console session engine for NetOpsTools.

pub mod console;
pub mod error;
pub mod net;
pub mod oui;
pub mod storage;

pub use error::{CoreError, Result};

/// Basic runtime metadata reported to GUI/CLI frontends.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub offline_ready: bool,
    pub oui_entries: usize,
    pub top_ports_count: usize,
}

/// Returns static and bundled-asset diagnostics for startup verification.
#[must_use]
pub fn app_info() -> AppInfo {
    AppInfo {
        name: "NetOpsTools",
        version: env!("CARGO_PKG_VERSION"),
        offline_ready: true,
        oui_entries: oui::bundled_entry_count(),
        top_ports_count: oui::bundled_top_ports_count(),
    }
}
