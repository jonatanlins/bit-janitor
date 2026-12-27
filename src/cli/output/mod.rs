mod human;
mod json;
#[cfg(test)]
mod tests;

use crate::core::types::{ModuleCategory, RetentionMode, RiskLevel};
use serde::Serialize;

pub use human::{write_clean_human, write_modules_human, write_scan_human};
pub use json::{render_clean_json, render_modules_json, render_scan_json};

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
