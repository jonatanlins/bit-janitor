mod human;
mod json;
mod schedule;
#[cfg(test)]
mod tests;

use crate::core::types::{ModuleCategory, RetentionMode, RiskLevel};
use serde::Serialize;

pub use human::{write_clean_human, write_modules_human, write_scan_human};
pub use json::{render_clean_json, render_modules_json, render_scan_json};
pub use schedule::{
    render_schedule_history_cleared_json, render_schedule_history_json, render_schedule_run_json,
    render_schedule_status_json, write_schedule_history_human, write_schedule_run_human,
    write_schedule_status_human,
};

/// Serializable description of a registered [`CleanerModule`](crate::core::types::CleanerModule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleDescriptor {
    pub id: String,
    pub short_name: String,
    pub name: String,
    pub category: ModuleCategory,
    pub risk_level: RiskLevel,
    pub requires_root: bool,
    pub retention_mode: RetentionMode,
    pub active_on_host: bool,
    pub description: String,
}
