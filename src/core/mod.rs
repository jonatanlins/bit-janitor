pub mod command;
pub mod error;
pub mod format;
pub mod modules;
pub mod safety;
pub mod sys;
pub mod types;

use crate::core::command::CommandSpec;
use crate::core::error::{CleanerError, Result};
use crate::core::modules::{
    ContainersModule, DevCachesModule, GenerationsModule, NixStoreModule, SystemTempModule,
    TrashModule,
};
use crate::core::types::{
    ActionStatus, CleanContext, CleanReport, CleanerModule, PrivilegedTask, ScanContext, ScanReport,
};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

/// Central orchestrator owning all registered [`CleanerModule`]s.
pub struct Engine {
    modules: Vec<Box<dyn CleanerModule>>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::default_modules()
    }
}

impl Engine {
    /// Creates an [`Engine`] preloaded with all 6 built-in NixOS cleaner modules.
    pub fn default_modules() -> Self {
        Self {
            modules: vec![
                Box::new(GenerationsModule::new()),
                Box::new(NixStoreModule::new()),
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
        for id in ids {
            if !known.contains(id.as_str()) {
                let mut valid: Vec<&str> = known.into_iter().collect();
                valid.sort_unstable();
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

        let tasks: Vec<PrivilegedTask> = {
            let guard = queue.lock().expect("lock privileged queue");
            guard.clone()
        };

        if tasks.is_empty() {
            return Ok(reports);
        }

        let mut all_commands = Vec::<CommandSpec>::new();
        let mut seen_displays = HashSet::<String>::new();
        for task in &tasks {
            for cmd in &task.commands {
                let disp = cmd.display_command();
                // Avoid running redundant identical `nix-collect-garbage` invocations inside one batch.
                if cmd.program == "nix-collect-garbage" && !seen_displays.insert(disp) {
                    continue;
                }
                all_commands.push(cmd.clone());
            }
        }

        let batch_summary = all_commands
            .iter()
            .map(CommandSpec::display_command)
            .collect::<Vec<_>>()
            .join("; ");

        let batch_result = ctx.scan.runner.run_privileged_batch(&all_commands);
        let queued_modules: HashSet<&str> = tasks.iter().map(|t| t.module_id.as_str()).collect();

        for report in &mut reports {
            if !queued_modules.contains(report.module_id.as_str()) {
                continue;
            }

            match &batch_result {
                Ok(out) => {
                    report
                        .logs
                        .push(format!("Executed single pkexec batch: {batch_summary}"));
                    if !out.stdout.trim().is_empty() {
                        report.logs.push(out.stdout.trim().to_string());
                    }
                    for action in &mut report.actions {
                        if action.status == ActionStatus::Skipped {
                            action.status = ActionStatus::Cleaned;
                            report.bytes_reclaimed = report
                                .bytes_reclaimed
                                .saturating_add(action.bytes_reclaimed);
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    report.errors.push(msg.clone());
                    for action in &mut report.actions {
                        if action.status == ActionStatus::Skipped {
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
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use chrono::Utc;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_unknown_module_id() {
        let engine = Engine::default_modules();
        let err = engine
            .validate_module_filter(Some(&["nonexistent".to_string()]))
            .unwrap_err();
        assert!(matches!(err, CleanerError::InvalidConfig(_)));
    }

    #[test]
    fn marks_queued_privileged_actions_failed_when_pkexec_fails() {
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

        let mut scan_ctx = ScanContext {
            runner,
            home_dir: dir.path().to_path_buf(),
            xdg_cache_home: dir.path().join(".cache"),
            xdg_data_home: dir.path().join(".local/share"),
            system_profiles_dir: sys_dir,
            hm_profiles_dir: dir.path().join("hm"),
            legacy_hm_profiles_dir: None,
            switch_to_configuration_bin: dir.path().join("stc"),
            tmp_dirs: vec![],
            retention: crate::core::types::RetentionPolicy {
                keep_generations: Some(1),
                older_than_days: None,
            },
            gc_root_max_depth: 4,
            journal_vacuum_size: "200M".to_string(),
            tmp_min_age_days: 7,
            now: Utc::now(),
        };
        scan_ctx.retention.keep_generations = Some(1);

        let clean_ctx = CleanContext::new(scan_ctx);
        let engine = Engine::default_modules();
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
}
