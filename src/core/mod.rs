pub mod analyzer;
pub mod cancel;
pub mod command;
pub mod disk_breakdown;
pub mod error;
pub mod format;
pub mod modules;
pub mod platform;
pub mod privilege;
pub mod safety;
pub mod schedule;
pub mod selection;
pub mod session;
pub mod sys;
pub mod types;

#[cfg(test)]
mod tests;

use crate::core::command::SystemCommandRunner;
use crate::core::error::{CleanerError, Result};
use crate::core::modules::{
    ApfsSnapshotsModule, ArchPacmanModule, ContainersModule, CoredumpsModule, DevCachesModule,
    FedoraDnfModule, FlatpakModule, GenerationsModule, HomebrewModule, MacOsAppCachesModule,
    NixStoreModule, OpenSuseZypperModule, SnapperModule, SystemTempModule, TrashModule,
    XcodeModule,
};
use crate::core::platform::HostCapabilities;
use crate::core::session::{SharedPrivilegedBatch, execute_shared_privileged_batch};
use crate::core::types::{CleanContext, CleanReport, CleanerModule, ScanContext, ScanReport};
use std::collections::HashSet;

/// Central orchestrator owning registered [`CleanerModule`]s.
pub struct Engine {
    modules: Vec<Box<dyn CleanerModule>>,
}

impl Engine {
    /// Creates an [`Engine`] probing live host capabilities and registering relevant modules.
    pub fn default_modules() -> Self {
        let runner = SystemCommandRunner::new();
        let caps = HostCapabilities::from_host_env(&runner);
        Self::for_capabilities(&caps)
    }

    /// Creates an [`Engine`] registering only modules relevant to `caps`.
    pub fn for_capabilities(caps: &HostCapabilities) -> Self {
        let modules = Self::all_modules()
            .modules
            .into_iter()
            .filter(|m| m.is_relevant(caps))
            .collect();
        Self { modules }
    }

    /// Creates an [`Engine`] preloaded with every built-in cleaner module regardless of host OS.
    pub fn all_modules() -> Self {
        Self {
            modules: vec![
                Box::new(GenerationsModule::new()),
                Box::new(NixStoreModule::new()),
                Box::new(FedoraDnfModule::new()),
                Box::new(ArchPacmanModule::new()),
                Box::new(OpenSuseZypperModule::new()),
                Box::new(SnapperModule::new()),
                Box::new(FlatpakModule::new()),
                Box::new(CoredumpsModule::new()),
                Box::new(HomebrewModule::new()),
                Box::new(XcodeModule::new()),
                Box::new(ApfsSnapshotsModule::new()),
                Box::new(MacOsAppCachesModule::new()),
                Box::new(ContainersModule::new()),
                Box::new(DevCachesModule::new()),
                Box::new(SystemTempModule::new()),
                Box::new(TrashModule::new()),
            ],
        }
    }

    /// Creates an [`Engine`] with custom modules (useful in tests).
    pub fn with_modules(modules: Vec<Box<dyn CleanerModule>>) -> Self {
        Self { modules }
    }

    /// Returns all registered modules in execution order.
    pub fn modules(&self) -> &[Box<dyn CleanerModule>] {
        &self.modules
    }

    /// Validates user-supplied module IDs against registered modules.
    pub fn validate_module_filter(&self, filter_modules: Option<&[String]>) -> Result<()> {
        let Some(ids) = filter_modules else {
            return Ok(());
        };
        let known: HashSet<&str> = self.modules.iter().map(|m| m.id()).collect();
        let mut catalog_ids: Option<HashSet<&'static str>> = None;

        for id in ids {
            if !known.contains(id.as_str()) {
                let mut valid: Vec<&str> = known.iter().copied().collect();
                valid.sort_unstable();
                let catalog = catalog_ids.get_or_insert_with(|| {
                    Self::all_modules()
                        .modules()
                        .iter()
                        .map(|m| m.id())
                        .collect()
                });
                if catalog.contains(id.as_str()) {
                    return Err(CleanerError::InvalidConfig(format!(
                        "module `{id}` is not active on this host (active modules: {})",
                        valid.join(", ")
                    )));
                }
                return Err(CleanerError::InvalidConfig(format!(
                    "unknown module `{id}` (valid modules: {})",
                    valid.join(", ")
                )));
            }
        }
        Ok(())
    }

    fn select_modules<'a>(
        &'a self,
        filter_modules: Option<&[String]>,
    ) -> Result<Vec<&'a dyn CleanerModule>> {
        self.validate_module_filter(filter_modules)?;
        let filter_set: Option<HashSet<&str>> =
            filter_modules.map(|ids| ids.iter().map(String::as_str).collect());

        Ok(self
            .modules
            .iter()
            .filter(|m| filter_set.as_ref().is_none_or(|set| set.contains(m.id())))
            .map(|m| m.as_ref())
            .collect())
    }

    /// Runs `scan` across all (or filtered) modules.
    ///
    /// Propagates [`CleanerError::Cancelled`] immediately, while isolating unexpected per-module
    /// errors into unavailable [`ScanReport`] entries so remaining modules stay usable.
    pub fn scan_all(
        &self,
        ctx: &ScanContext,
        filter_modules: Option<&[String]>,
    ) -> Result<Vec<ScanReport>> {
        let selected = self.select_modules(filter_modules)?;
        let mut reports = Vec::with_capacity(selected.len());
        for module in selected {
            ctx.cancel.check()?;
            match module.scan(ctx) {
                Ok(report) => reports.push(report),
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    let msg = err.to_string();
                    reports.push(ScanReport::unavailable_on(
                        module,
                        ctx.platform,
                        format!("Scan failed: {msg}"),
                        vec![msg],
                    ));
                }
            }
            ctx.cancel.check()?;
        }
        Ok(reports)
    }

    /// Runs `clean` across all (or filtered) modules, batching all privileged commands
    /// into a single [`CommandRunner::run_privileged_tasks`](command::CommandRunner::run_privileged_tasks) call.
    ///
    /// Unexpected non-cancellation errors from individual modules are isolated into failed
    /// [`CleanReport`] entries so already-completed modules and queued privileged tasks still
    /// execute and report accurately.
    pub fn clean_all(
        &self,
        ctx: &CleanContext,
        filter_modules: Option<&[String]>,
        dry_run: bool,
    ) -> Result<Vec<CleanReport>> {
        let selected = self.select_modules(filter_modules)?;
        let batch = SharedPrivilegedBatch::new();
        let module_ctx = ctx.clone().with_shared_batch(batch.clone());

        let mut reports = Vec::with_capacity(selected.len());
        for module in selected {
            match module.clean(&module_ctx, dry_run) {
                Ok(report) => reports.push(report),
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => reports.push(CleanReport {
                    module_id: module.id().to_string(),
                    module_name: module.name_for(ctx.scan.platform).to_string(),
                    dry_run,
                    actions: Vec::new(),
                    bytes_reclaimed: 0,
                    logs: Vec::new(),
                    errors: vec![err.to_string()],
                }),
            }
        }

        if !dry_run {
            execute_shared_privileged_batch(ctx.scan.runner.as_ref(), &batch, &mut reports);
        }

        Ok(reports)
    }
}
