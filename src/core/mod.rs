pub mod command;
pub mod error;
pub mod format;
pub mod modules;
pub mod platform;
pub mod safety;
pub mod sys;
pub mod types;

use crate::core::command::{CommandSpec, HostPlatform, SystemCommandRunner};
use crate::core::error::{CleanerError, Result};
use crate::core::modules::{
    ApfsSnapshotsModule, ArchPacmanModule, ContainersModule, CoredumpsModule, DevCachesModule,
    FedoraDnfModule, FlatpakModule, GenerationsModule, HomebrewModule, MacOsAppCachesModule,
    NixStoreModule, OpenSuseZypperModule, SnapperModule, SystemTempModule, TrashModule,
    XcodeModule,
};
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::types::{
    ActionStatus, CleanContext, CleanReport, CleanerModule, PrivilegedTask, ScanContext, ScanReport,
};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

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
        let mut modules: Vec<Box<dyn CleanerModule>> = Vec::new();

        if caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix {
            modules.push(Box::new(GenerationsModule::new()));
            modules.push(Box::new(NixStoreModule::new()));
        }

        if caps.platform == HostPlatform::Linux {
            if caps.distro == Some(LinuxDistro::Fedora) || caps.has_dnf || caps.has_rpm_ostree {
                modules.push(Box::new(FedoraDnfModule::new()));
            }
            if caps.distro == Some(LinuxDistro::Arch) || caps.has_pacman {
                modules.push(Box::new(ArchPacmanModule::new()));
            }
            if caps.distro == Some(LinuxDistro::OpenSuse) || caps.has_zypper {
                modules.push(Box::new(OpenSuseZypperModule::new()));
            }
            if caps.distro == Some(LinuxDistro::OpenSuse) || caps.has_snapper {
                modules.push(Box::new(SnapperModule::new()));
            }
            if caps.has_flatpak {
                modules.push(Box::new(FlatpakModule::new()));
            }
            if caps.has_systemd_coredump {
                modules.push(Box::new(CoredumpsModule::new()));
            }
        } else if caps.platform == HostPlatform::MacOs {
            if caps.has_homebrew {
                modules.push(Box::new(HomebrewModule::new()));
            }
            if caps.has_xcode {
                modules.push(Box::new(XcodeModule::new()));
            }
            if caps.has_tmutil {
                modules.push(Box::new(ApfsSnapshotsModule::new()));
            }
            modules.push(Box::new(MacOsAppCachesModule::new()));
        }

        modules.push(Box::new(ContainersModule::new()));
        modules.push(Box::new(DevCachesModule::new()));
        modules.push(Box::new(SystemTempModule::new()));
        modules.push(Box::new(TrashModule::new()));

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
    pub fn scan_all(
        &self,
        ctx: &ScanContext,
        filter_modules: Option<&[String]>,
    ) -> Result<Vec<ScanReport>> {
        let selected = self.select_modules(filter_modules)?;
        let mut reports = Vec::with_capacity(selected.len());
        for module in selected {
            reports.push(module.scan(ctx)?);
        }
        Ok(reports)
    }

    /// Runs `clean` across all (or filtered) modules, batching all privileged commands
    /// into a single [`CommandRunner::run_privileged_batch`](command::CommandRunner::run_privileged_batch) call.
    pub fn clean_all(
        &self,
        ctx: &CleanContext,
        filter_modules: Option<&[String]>,
        dry_run: bool,
    ) -> Result<Vec<CleanReport>> {
        let selected = self.select_modules(filter_modules)?;
        let queue = Arc::new(Mutex::new(Vec::<PrivilegedTask>::new()));

        let mut module_ctx = ctx.clone();
        module_ctx.privileged_queue = Some(Arc::clone(&queue));

        let mut reports = Vec::with_capacity(selected.len());
        for module in selected {
            reports.push(module.clean(&module_ctx, dry_run)?);
        }

        if dry_run {
            return Ok(reports);
        }

        let mut tasks: Vec<PrivilegedTask> = {
            let guard = queue.lock().expect("lock privileged queue");
            guard.clone()
        };

        if tasks.is_empty() {
            return Ok(reports);
        }

        let mut seen_gc_displays = HashSet::<String>::new();
        for task in &mut tasks {
            task.commands.retain(|cmd| {
                let is_gc = Path::new(&cmd.program).file_name().and_then(|n| n.to_str())
                    == Some("nix-collect-garbage");
                let disp = cmd.display_command();
                // Avoid running redundant identical `nix-collect-garbage` invocations inside one batch.
                !(is_gc && !seen_gc_displays.insert(disp))
            });
        }

        let backend_label = ctx.scan.runner.privilege_backend_label();
        let batch_result = ctx.scan.runner.run_privileged_tasks(&tasks);

        match batch_result {
            Ok(outcomes) => {
                for (idx, task) in tasks.iter().enumerate() {
                    let Some(report) = reports.iter_mut().find(|r| r.module_id == task.module_id)
                    else {
                        continue;
                    };
                    let outcome = outcomes.get(idx);
                    let task_summary = if task.commands.is_empty() {
                        "(deduplicated nix-collect-garbage)".to_string()
                    } else {
                        task.commands
                            .iter()
                            .map(CommandSpec::display_command)
                            .collect::<Vec<_>>()
                            .join("; ")
                    };

                    let is_matching_action = |item_id: &str| {
                        task.item_ids.is_empty() || task.item_ids.iter().any(|id| id == item_id)
                    };

                    match outcome {
                        Some(out) if out.success() => {
                            report.logs.push(format!(
                                "Executed single privileged batch ({backend_label}): {task_summary}"
                            ));
                            if !out.output.trim().is_empty() {
                                report.logs.push(out.output.trim().to_string());
                            }
                            for action in &mut report.actions {
                                if action.status == ActionStatus::Skipped
                                    && is_matching_action(&action.item_id)
                                {
                                    action.status = ActionStatus::Cleaned;
                                    report.bytes_reclaimed = report
                                        .bytes_reclaimed
                                        .saturating_add(action.bytes_reclaimed);
                                }
                            }
                        }
                        Some(out) => {
                            let msg = if out.output.trim().is_empty() {
                                format!(
                                    "privileged command `{task_summary}` failed (exit {})",
                                    out.exit_code
                                )
                            } else {
                                format!(
                                    "privileged command `{task_summary}` failed (exit {}): {}",
                                    out.exit_code,
                                    out.output.trim()
                                )
                            };
                            report.errors.push(msg.clone());
                            for action in &mut report.actions {
                                if action.status == ActionStatus::Skipped
                                    && is_matching_action(&action.item_id)
                                {
                                    action.status = ActionStatus::Failed(msg.clone());
                                    action.bytes_reclaimed = 0;
                                }
                            }
                        }
                        None => {
                            let msg = format!(
                                "privileged task `{task_summary}` produced no outcome record"
                            );
                            report.errors.push(msg.clone());
                            for action in &mut report.actions {
                                if action.status == ActionStatus::Skipped
                                    && is_matching_action(&action.item_id)
                                {
                                    action.status = ActionStatus::Failed(msg.clone());
                                    action.bytes_reclaimed = 0;
                                }
                            }
                        }
                    }
                }
            }
            Err(err) => {
                let msg = err.to_string();
                for task in &tasks {
                    let Some(report) = reports.iter_mut().find(|r| r.module_id == task.module_id)
                    else {
                        continue;
                    };
                    if !report.errors.contains(&msg) {
                        report.errors.push(msg.clone());
                    }
                    let is_matching_action = |item_id: &str| {
                        task.item_ids.is_empty() || task.item_ids.iter().any(|id| id == item_id)
                    };
                    for action in &mut report.actions {
                        if action.status == ActionStatus::Skipped
                            && is_matching_action(&action.item_id)
                        {
                            action.status = ActionStatus::Failed(msg.clone());
                            action.bytes_reclaimed = 0;
                        }
                    }
                }
            }
        }

        Ok(reports)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner, PrivilegedTaskOutcome};
    use std::fs;
    use std::os::unix::fs::symlink;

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
                .on_privileged_batch(|_| {
                    Err(CleanerError::CommandFailed {
                        program: "pkexec".to_string(),
                        args: vec![],
                        status: Some(126),
                        stderr: "Authentication dismissed".to_string(),
                    })
                }),
        );

        let mut scan_ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        scan_ctx.system_profiles_dir = sys_dir;
        scan_ctx.retention = crate::core::types::RetentionPolicy {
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
        scan_ctx.system_profiles_dir = sys_dir;
        scan_ctx.retention = crate::core::types::RetentionPolicy {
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
}
