mod context;
mod models;
mod policy;
#[cfg(test)]
mod tests;

pub use context::{CleanContext, CleanerModule, ScanContext};
pub use models::{
    ActionStatus, CleanActionResult, CleanReport, PrivilegedTask, ScanItem, ScanReport,
};
pub use policy::{
    ItemSelection, ModuleCategory, OptInKind, RetentionMode, RetentionPolicy, RetentionUnit,
    RiskLevel, ScanPolicy, UnattendedSupport,
};
