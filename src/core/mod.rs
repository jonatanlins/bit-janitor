pub mod cancel;
pub mod command;
pub mod error;
pub mod format;
pub mod modules;
pub mod platform;
pub mod privilege;
pub mod safety;
pub mod selection;
pub mod session;
pub mod sys;
pub mod types;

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

impl Default for Engine {
    fn default() -> Self {
        Self::default_modules()
    }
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
            ctx.check_cancelled()?;
            match module.scan(ctx) {
                Ok(report) => reports.push(report),
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => {
                    let msg = err.to_string();
                    reports.push(ScanReport::unavailable(
                        module,
                        format!("Scan failed: {msg}"),
                        vec![msg],
                    ));
                }
            }
            ctx.check_cancelled()?;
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
        let module_ctx = ctx.with_shared_batch(batch.clone());

        let mut reports = Vec::with_capacity(selected.len());
        for module in selected {
            match module.clean(&module_ctx, dry_run) {
                Ok(report) => reports.push(report),
                Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                Err(err) => reports.push(CleanReport {
                    module_id: module.id().to_string(),
                    module_name: module.name().to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner, PrivilegedTaskOutcome};
    use crate::core::platform::LinuxDistro;
    use crate::core::types::ActionStatus;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    #[test]
    fn rejects_unknown_module_id_and_inactive_host_module_clearly() {
        let engine = Engine::all_modules();
        let err = engine
            .validate_module_filter(Some(&["nonexistent".to_string()]))
            .unwrap_err();
        assert!(matches!(err, CleanerError::InvalidConfig(ref m) if m.contains("unknown module")));

        let non_nix = Engine::for_capabilities(&HostCapabilities::linux(LinuxDistro::Other));
        let inactive_err = non_nix
            .validate_module_filter(Some(&["generations".to_string()]))
            .unwrap_err();
        assert!(
            matches!(inactive_err, CleanerError::InvalidConfig(ref m) if m.contains("not active on this host")),
            "expected inactive-module error, got: {inactive_err}"
        );
    }

    #[test]
    fn default_modules_always_registers_core_cross_platform_modules() {
        let engine = Engine::default_modules();
        let ids: Vec<&str> = engine.modules().iter().map(|m| m.id()).collect();
        for required in ["containers", "dev_caches", "system_temp", "trash"] {
            assert!(
                ids.contains(&required),
                "expected core module `{required}` in default_modules(), got {ids:?}"
            );
        }
    }

    #[test]
    fn for_capabilities_registers_nix_modules_only_when_nixos_or_has_nix() {
        let nixos_ids: Vec<&str> = Engine::for_capabilities(&HostCapabilities::nixos())
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(nixos_ids.contains(&"generations"));
        assert!(nixos_ids.contains(&"nix_store"));

        let no_nix_caps = HostCapabilities::linux(LinuxDistro::DebianUbuntu);
        let no_nix_ids: Vec<&str> = Engine::for_capabilities(&no_nix_caps)
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(!no_nix_ids.contains(&"generations"));
        assert!(!no_nix_ids.contains(&"nix_store"));
        assert_eq!(
            no_nix_ids,
            vec!["containers", "dev_caches", "system_temp", "trash"]
        );

        let mut standalone_mac = HostCapabilities::macos();
        standalone_mac.has_nix = true;
        standalone_mac.has_homebrew = true;
        standalone_mac.has_xcode = true;
        standalone_mac.has_tmutil = true;
        let mac_ids: Vec<&str> = Engine::for_capabilities(&standalone_mac)
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(mac_ids.contains(&"generations"));
        assert!(mac_ids.contains(&"nix_store"));
        assert!(mac_ids.contains(&"homebrew"));
        assert!(mac_ids.contains(&"xcode"));
        assert!(mac_ids.contains(&"apfs_snapshots"));
        assert!(mac_ids.contains(&"macos_caches"));
        assert!(!mac_ids.contains(&"fedora_dnf"));
        assert!(!mac_ids.contains(&"arch_pacman"));
        assert!(!mac_ids.contains(&"snapper"));
        assert!(!mac_ids.contains(&"flatpak"));

        let mut fed_caps = HostCapabilities::linux(LinuxDistro::Fedora);
        fed_caps.has_dnf = true;
        fed_caps.has_flatpak = true;
        let fed_ids: Vec<&str> = Engine::for_capabilities(&fed_caps)
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(fed_ids.contains(&"fedora_dnf"));
        assert!(fed_ids.contains(&"flatpak"));
        assert!(!fed_ids.contains(&"homebrew"));
        assert!(!fed_ids.contains(&"arch_pacman"));

        let mut arch_caps = HostCapabilities::linux(LinuxDistro::Arch);
        arch_caps.has_pacman = true;
        let arch_ids: Vec<&str> = Engine::for_capabilities(&arch_caps)
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(arch_ids.contains(&"arch_pacman"));
        assert!(!arch_ids.contains(&"fedora_dnf"));

        let mut suse_caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
        suse_caps.has_zypper = true;
        suse_caps.has_snapper = true;
        let suse_ids: Vec<&str> = Engine::for_capabilities(&suse_caps)
            .modules()
            .iter()
            .map(|m| m.id())
            .collect();
        assert!(suse_ids.contains(&"opensuse_zypper"));
        assert!(suse_ids.contains(&"snapper"));
        assert_eq!(Engine::all_modules().modules().len(), 16);
    }

    #[test]
    fn marks_queued_privileged_actions_failed_when_escalation_fails() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        fs::create_dir_all(&sys_dir).unwrap();
        let s1 = sys_dir.join("system-1-link");
        let s2 = sys_dir.join("system-2-link");
        symlink("/nix/store/1111-sys1", &s1).unwrap();
        symlink("/nix/store/2222-sys2", &s2).unwrap();
        symlink("system-2-link", sys_dir.join("system")).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("journalctl")
                .on_command(
                    "journalctl",
                    &["--disk-usage"],
                    Ok(CommandOutput::ok(
                        "Archived and active journals take up 400.0M in the file system.\n",
                    )),
                )
                .on_privileged_tasks(|_| {
                    Err(CleanerError::CommandFailed {
                        program: "pkexec".to_string(),
                        args: vec![],
                        status: Some(126),
                        stderr: "Authentication dismissed".to_string(),
                    })
                }),
        );

        let mut scan_ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        scan_ctx.paths.system_profiles_dir = sys_dir;
        scan_ctx.policy.retention = crate::core::types::RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let clean_ctx = CleanContext::new(scan_ctx);
        let engine = Engine::for_capabilities(&HostCapabilities::nixos());
        let reports = engine
            .clean_all(
                &clean_ctx,
                Some(&["generations".to_string(), "system_temp".to_string()]),
                false,
            )
            .expect("clean_all");

        for report in reports {
            assert!(!report.errors.is_empty());
            assert_eq!(report.bytes_reclaimed, 0);
            assert!(
                report
                    .actions
                    .iter()
                    .all(|a| matches!(a.status, ActionStatus::Failed(_)))
            );
        }
    }

    #[test]
    fn isolates_partial_privileged_batch_failures_per_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        fs::create_dir_all(&sys_dir).unwrap();
        let s1 = sys_dir.join("system-1-link");
        let s2 = sys_dir.join("system-2-link");
        symlink("/nix/store/1111-sys1", &s1).unwrap();
        symlink("/nix/store/2222-sys2", &s2).unwrap();
        symlink("system-2-link", sys_dir.join("system")).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("journalctl")
                .on_command(
                    "journalctl",
                    &["--disk-usage"],
                    Ok(CommandOutput::ok(
                        "Archived and active journals take up 400.0M in the file system.\n",
                    )),
                )
                .on_privileged_tasks(|tasks| {
                    assert_eq!(tasks.len(), 2);
                    assert_eq!(tasks[0].module_id, "generations");
                    assert_eq!(tasks[1].module_id, "system_temp");
                    Ok(vec![
                        PrivilegedTaskOutcome {
                            task_index: 0,
                            exit_code: 0,
                            output: "generations deleted".to_string(),
                        },
                        PrivilegedTaskOutcome {
                            task_index: 1,
                            exit_code: 1,
                            output: "journalctl failed: permission denied".to_string(),
                        },
                    ])
                }),
        );

        let mut scan_ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        scan_ctx.paths.system_profiles_dir = sys_dir;
        scan_ctx.policy.retention = crate::core::types::RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let clean_ctx = CleanContext::new(scan_ctx);
        let engine = Engine::for_capabilities(&HostCapabilities::nixos());
        let reports = engine
            .clean_all(
                &clean_ctx,
                Some(&["generations".to_string(), "system_temp".to_string()]),
                false,
            )
            .expect("clean_all");

        let gen_rep = reports
            .iter()
            .find(|r| r.module_id == "generations")
            .unwrap();
        assert!(gen_rep.errors.is_empty());
        assert_eq!(gen_rep.actions.len(), 1);
        assert_eq!(gen_rep.actions[0].status, ActionStatus::Cleaned);

        let sys_rep = reports
            .iter()
            .find(|r| r.module_id == "system_temp")
            .unwrap();
        assert_eq!(sys_rep.errors.len(), 1);
        assert!(sys_rep.errors[0].contains("exit 1"));
        assert!(sys_rep.errors[0].contains("journalctl failed"));
        assert_eq!(sys_rep.bytes_reclaimed, 0);
        assert!(matches!(sys_rep.actions[0].status, ActionStatus::Failed(_)));
    }

    #[test]
    fn scan_all_aborts_immediately_when_cancelled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token = crate::core::cancel::CancelToken::new();
        token.cancel();

        let ctx =
            ScanContext::for_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf())
                .with_cancel(token);
        let engine = Engine::for_capabilities(&HostCapabilities::nixos());
        let res = engine.scan_all(&ctx, None);
        assert!(matches!(res, Err(CleanerError::Cancelled)));
    }

    #[test]
    fn scan_all_and_clean_all_isolate_single_module_errors_and_preserve_queued_batches() {
        use crate::core::command::CommandSpec;
        use crate::core::session::{ModuleCleanSession, PendingAction};
        use crate::core::types::RiskLevel;

        struct FailingModule;
        impl CleanerModule for FailingModule {
            fn id(&self) -> &'static str {
                "failing"
            }
            fn name(&self) -> &'static str {
                "Failing"
            }
            fn description(&self) -> &'static str {
                "always errors"
            }
            fn risk_level(&self) -> RiskLevel {
                RiskLevel::Safe
            }
            fn requires_root(&self) -> bool {
                false
            }
            fn scan(&self, _ctx: &ScanContext) -> Result<ScanReport> {
                Err(CleanerError::ParseError("corrupt metadata".to_string()))
            }
            fn clean(&self, _ctx: &CleanContext, _dry_run: bool) -> Result<CleanReport> {
                Err(CleanerError::ParseError("clean boom".to_string()))
            }
        }

        struct HealthyPrivModule;
        impl CleanerModule for HealthyPrivModule {
            fn id(&self) -> &'static str {
                "healthy_priv"
            }
            fn name(&self) -> &'static str {
                "Healthy Priv"
            }
            fn description(&self) -> &'static str {
                "queues one privileged task"
            }
            fn risk_level(&self) -> RiskLevel {
                RiskLevel::Safe
            }
            fn requires_root(&self) -> bool {
                true
            }
            fn scan(&self, _ctx: &ScanContext) -> Result<ScanReport> {
                Ok(ScanReport::for_module(
                    self,
                    true,
                    None,
                    Vec::new(),
                    Vec::new(),
                ))
            }
            fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
                let mut session = ModuleCleanSession::new(self, ctx, dry_run);
                session.submit_privileged(
                    "healthy:task",
                    "healthy task",
                    vec![CommandSpec::new("echo", ["ok"], true)],
                    vec![PendingAction {
                        item_id: "healthy:task".to_string(),
                        description: "healthy task".to_string(),
                        bytes_reclaimed: 256,
                        bytes_estimated: false,
                    }],
                    None,
                );
                Ok(session.finish())
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(MockCommandRunner::new());
        let scan_ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
        let engine =
            Engine::with_modules(vec![Box::new(HealthyPrivModule), Box::new(FailingModule)]);

        let scans = engine
            .scan_all(&scan_ctx, None)
            .expect("scan_all isolates error");
        assert_eq!(scans.len(), 2);
        assert!(scans[0].available);
        assert!(!scans[1].available);
        assert!(
            scans[1]
                .unavailable_reason
                .as_deref()
                .unwrap()
                .contains("corrupt metadata")
        );

        let cleans = engine
            .clean_all(&CleanContext::new(scan_ctx), None, false)
            .expect("clean_all isolates error");
        assert_eq!(cleans.len(), 2);
        assert!(cleans[0].errors.is_empty());
        assert_eq!(cleans[0].bytes_reclaimed, 256);
        assert_eq!(cleans[0].actions[0].status, ActionStatus::Cleaned);
        assert_eq!(cleans[1].errors.len(), 1);
        assert!(cleans[1].errors[0].contains("clean boom"));
        assert_eq!(runner.recorded_privileged_batches().len(), 1);
    }
}
