use crate::core::command::CommandSpec;
use crate::core::error::{CleanerError, Result};
use crate::core::format::checked_cutoff_days;
use crate::core::modules::nix_common::{append_daemon_hint_if_needed, resolve_nix_bin};
use crate::core::platform::{HostCapabilities, LinuxDistro};
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RetentionMode, RetentionPolicy,
    RetentionUnit, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Discovered Nix profile generation symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    pub number: u64,
    pub path: PathBuf,
    pub target: PathBuf,
    pub created_at: DateTime<Utc>,
    pub is_current: bool,
}

/// Cleaner module for NixOS system and Home Manager generations (`generations`).
#[derive(Debug, Default)]
pub struct GenerationsModule;

impl GenerationsModule {
    pub fn new() -> Self {
        Self
    }

    /// Lists `<prefix>-<N>-link` generations in `dir`, marking whichever matches the `<prefix>` active symlink.
    pub fn list_generations(dir: &Path, prefix: &str) -> Result<Vec<Generation>> {
        Self::list_generations_with_booted(dir, prefix, None)
    }

    /// Lists `<prefix>-<N>-link` generations in `dir`, marking generations matching either the
    /// `<prefix>` active symlink or an optional booted system symlink (e.g. `/run/booted-system`).
    pub fn list_generations_with_booted(
        dir: &Path,
        prefix: &str,
        booted_system: Option<&Path>,
    ) -> Result<Vec<Generation>> {
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let active_link = dir.join(prefix);
        let active_name = fs::read_link(&active_link)
            .ok()
            .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()));
        let active_target = fs::canonicalize(&active_link).ok();
        let booted_target = booted_system
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| fs::canonicalize(p).ok());

        let expected_prefix = format!("{prefix}-");
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(CleanerError::io(dir, e)),
        };

        let mut generations = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            let Some(rest) = name.strip_prefix(&expected_prefix) else {
                continue;
            };
            let Some(num_str) = rest.strip_suffix("-link") else {
                continue;
            };
            let Ok(number) = num_str.parse::<u64>() else {
                continue;
            };

            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_symlink() {
                continue;
            }

            let target = fs::read_link(&path).unwrap_or_else(|_| path.clone());
            let created_at = meta
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or_else(|_| Utc::now());

            let matches_name = active_name.as_deref() == Some(name.as_ref());
            let cand_canon = fs::canonicalize(&path).ok();
            let matches_target = active_target
                .as_ref()
                .zip(cand_canon.as_ref())
                .is_some_and(|(active, cand)| cand == active);
            let matches_booted = booted_target
                .as_ref()
                .zip(cand_canon.as_ref())
                .is_some_and(|(booted, cand)| cand == booted);

            generations.push(Generation {
                number,
                path,
                target,
                created_at,
                is_current: matches_name || matches_target || matches_booted,
            });
        }

        generations.sort_by_key(|g| std::cmp::Reverse(g.number));
        Ok(generations)
    }

    /// Returns the subset of `gens` eligible for deletion under `policy`.
    ///
    /// The active/booted generation (`gen.is_current`) is ALWAYS preserved.
    /// If no generation is marked active (e.g. broken profile symlink), at least the newest
    /// generation is preserved even when `keep_generations` is `Some(0)`.
    /// When both `keep_generations` and `older_than_days` are set, a generation is deleted
    /// only if it satisfies neither protection (conservative intersection).
    pub fn select_removable_generations(
        gens: &[Generation],
        policy: &RetentionPolicy,
        now: DateTime<Utc>,
    ) -> Vec<Generation> {
        let mut sorted = gens.to_vec();
        sorted.sort_by_key(|g| std::cmp::Reverse(g.number));

        let cutoff = match policy.older_than_days {
            Some(days) => match checked_cutoff_days(now, days) {
                Some(dt) => Some(dt),
                None => return Vec::new(),
            },
            None => None,
        };

        let has_current = sorted.iter().any(|g| g.is_current);
        let effective_keep = match policy.keep_generations {
            Some(0) if !has_current => Some(1),
            other => other,
        };

        sorted
            .into_iter()
            .enumerate()
            .filter(|(idx, g)| {
                if g.is_current {
                    return false;
                }
                if let Some(keep) = effective_keep
                    && *idx < keep
                {
                    return false;
                }
                if let Some(cutoff_dt) = cutoff
                    && g.created_at > cutoff_dt
                {
                    return false;
                }
                true
            })
            .map(|(_, g)| g)
            .collect()
    }

    fn resolve_hm_dir(ctx: &ScanContext) -> Option<PathBuf> {
        if !Self::list_generations(&ctx.paths.hm_profiles_dir, "home-manager")
            .unwrap_or_default()
            .is_empty()
        {
            return Some(ctx.paths.hm_profiles_dir.clone());
        }
        if let Some(legacy) = &ctx.paths.legacy_hm_profiles_dir
            && !Self::list_generations(legacy, "home-manager")
                .unwrap_or_default()
                .is_empty()
        {
            return Some(legacy.clone());
        }
        None
    }

    fn parse_path_info_output(stdout: &str) -> HashMap<String, u64> {
        let mut map = HashMap::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(path) = parts.next() else {
                continue;
            };
            let Some(size_str) = parts.next() else {
                continue;
            };
            if let Ok(bytes) = size_str.parse::<u64>() {
                map.insert(path.to_string(), bytes);
            }
        }
        map
    }

    fn query_closure_nar_sizes(
        ctx: &ScanContext,
        paths: &[PathBuf],
        warnings: &mut Vec<String>,
    ) -> Result<Option<HashMap<String, u64>>> {
        ctx.check_cancelled()?;
        if paths.is_empty() {
            return Ok(Some(HashMap::new()));
        }
        let Some(nix_bin) = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix",
        ) else {
            return Ok(None);
        };

        let mut args: Vec<String> = vec![
            "--extra-experimental-features".to_string(),
            "nix-command".to_string(),
            "path-info".to_string(),
            "-r".to_string(),
            "-s".to_string(),
        ];
        for p in paths {
            args.push(p.to_string_lossy().into_owned());
        }
        let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
        match ctx.runner.run(&nix_bin, &arg_refs) {
            Ok(out) => Ok(Some(Self::parse_path_info_output(&out.stdout))),
            Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!("Could not estimate generation closure size: {err}"));
                Ok(None)
            }
        }
    }

    fn estimate_exclusive_bytes(
        ctx: &ScanContext,
        all_gens: &[Generation],
        removable: &[Generation],
        warnings: &mut Vec<String>,
    ) -> Result<HashMap<u64, u64>> {
        let mut result = HashMap::new();
        if removable.is_empty() {
            return Ok(result);
        }

        let removable_nums: HashSet<u64> = removable.iter().map(|g| g.number).collect();
        let kept_paths: Vec<PathBuf> = all_gens
            .iter()
            .filter(|g| !removable_nums.contains(&g.number))
            .map(|g| g.path.clone())
            .collect();
        let removable_paths: Vec<PathBuf> = removable.iter().map(|g| g.path.clone()).collect();

        let Some(removable_map) = Self::query_closure_nar_sizes(ctx, &removable_paths, warnings)?
        else {
            return Ok(result);
        };
        let kept_map = if kept_paths.is_empty() {
            HashMap::new()
        } else {
            let Some(map) = Self::query_closure_nar_sizes(ctx, &kept_paths, warnings)? else {
                // Do not treat a failed kept-closure query as empty; doing so would count shared
                // system packages as exclusively reclaimable.
                return Ok(result);
            };
            map
        };

        let exclusive_total: u64 = removable_map
            .iter()
            .filter(|(store_path, _)| !kept_map.contains_key(*store_path))
            .fold(0u64, |acc, (_, bytes)| acc.saturating_add(*bytes));

        let count = removable.len() as u64;
        let base = exclusive_total / count;
        let rem = exclusive_total % count;
        for (idx, g) in removable.iter().enumerate() {
            let share = base + if (idx as u64) < rem { 1 } else { 0 };
            result.insert(g.number, share);
        }
        Ok(result)
    }

    fn build_system_commands(ctx: &ScanContext, gen_numbers: &[u64]) -> Vec<CommandSpec> {
        let nix_env_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-env",
        )
        .unwrap_or_else(|| "nix-env".to_string());
        let nix_gc_bin = resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-collect-garbage",
        )
        .unwrap_or_else(|| "nix-collect-garbage".to_string());

        let profile_path = ctx.paths.system_profiles_dir.join("system");
        let mut delete_args = vec![
            "--profile".to_string(),
            profile_path.to_string_lossy().into_owned(),
            "--delete-generations".to_string(),
        ];
        for num in gen_numbers {
            delete_args.push(num.to_string());
        }

        let mut cmds = vec![
            CommandSpec::new(nix_env_bin, delete_args, true),
            CommandSpec::new(nix_gc_bin, Vec::<String>::new(), true),
        ];

        let switch_bin = &ctx.paths.switch_to_configuration_bin;
        if !switch_bin.as_os_str().is_empty()
            && (switch_bin.exists() || ctx.runner.command_exists(&switch_bin.to_string_lossy()))
        {
            cmds.push(CommandSpec::new(
                switch_bin.to_string_lossy().into_owned(),
                ["boot"],
                true,
            ));
        }

        cmds
    }
}

impl CleanerModule for GenerationsModule {
    fn id(&self) -> &'static str {
        "generations"
    }

    fn name(&self) -> &'static str {
        "NixOS / nix-darwin & Home Manager Generations"
    }

    fn short_name(&self) -> &'static str {
        "Generations"
    }

    fn description(&self) -> &'static str {
        "Removes old NixOS / nix-darwin system and Home Manager profile generations (refreshes boot menu on NixOS)"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::Nix
    }

    fn retention_mode(&self) -> RetentionMode {
        RetentionMode::GenerationsAndAge {
            unit: RetentionUnit::Generations,
        }
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        true
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        // System generations (protecting both active profile and currently booted NixOS system)
        let booted_path = (!ctx.paths.booted_system_path.as_os_str().is_empty())
            .then_some(ctx.paths.booted_system_path.as_path());
        let sys_gens = match Self::list_generations_with_booted(
            &ctx.paths.system_profiles_dir,
            "system",
            booted_path,
        ) {
            Ok(gens) => gens,
            Err(err) => {
                warnings.push(format!("Could not read system profiles: {err}"));
                Vec::new()
            }
        };
        // Home Manager generations
        let hm_dir = Self::resolve_hm_dir(ctx);
        let hm_gens = if let Some(ref dir) = hm_dir {
            match Self::list_generations(dir, "home-manager") {
                Ok(gens) => gens,
                Err(err) => {
                    warnings.push(format!("Could not read Home Manager profiles: {err}"));
                    Vec::new()
                }
            }
        } else {
            Vec::new()
        };

        if sys_gens.is_empty() && hm_gens.is_empty() {
            let has_nix = ctx.paths.nix_store_dir.is_dir()
                || resolve_nix_bin(
                    ctx.runner.as_ref(),
                    &ctx.paths.home_dir,
                    &ctx.paths.xdg_state_home,
                    "nix",
                )
                .is_some()
                || resolve_nix_bin(
                    ctx.runner.as_ref(),
                    &ctx.paths.home_dir,
                    &ctx.paths.xdg_state_home,
                    "nix-env",
                )
                .is_some()
                || resolve_nix_bin(
                    ctx.runner.as_ref(),
                    &ctx.paths.home_dir,
                    &ctx.paths.xdg_state_home,
                    "nix-collect-garbage",
                )
                .is_some();

            let reason = if has_nix {
                "No NixOS / nix-darwin system or Home Manager profiles found on this host"
            } else {
                "Nix is not installed (no NixOS / nix-darwin system or Home Manager profiles found)"
            };

            return Ok(ScanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                module_description: self.description().to_string(),
                category: self.category(),
                retention_mode: self.retention_mode(),
                risk_level: self.risk_level(),
                requires_root: false,
                available: false,
                unavailable_reason: Some(reason.to_string()),
                items,
                warnings,
            });
        }

        if resolve_nix_bin(
            ctx.runner.as_ref(),
            &ctx.paths.home_dir,
            &ctx.paths.xdg_state_home,
            "nix-env",
        )
        .is_none()
        {
            warnings.push(
                "nix-env was not found in PATH or standard Nix profile directories; generation deletion requires nix-env"
                    .to_string(),
            );
        }

        let sys_removable =
            Self::select_removable_generations(&sys_gens, &ctx.policy.retention, ctx.now);
        let sys_sizes =
            Self::estimate_exclusive_bytes(ctx, &sys_gens, &sys_removable, &mut warnings)?;

        for g in sys_removable {
            let size = sys_sizes.get(&g.number).copied().unwrap_or(0);
            let date_str = g.created_at.format("%Y-%m-%d %H:%M UTC");
            items.push(ScanItem {
                id: format!("generations:system:{}", g.number),
                title: format!("System generation #{}", g.number),
                description: format!("Created {date_str} ({})", g.path.display()),
                path: Some(g.path),
                size_bytes: size,
                size_estimated: true,
                risk_level: RiskLevel::Moderate,
                selected_by_default: true,
                opt_in: None,
                requires_root: true,
            });
        }

        if !hm_gens.is_empty() {
            let hm_removable =
                Self::select_removable_generations(&hm_gens, &ctx.policy.retention, ctx.now);
            let hm_sizes =
                Self::estimate_exclusive_bytes(ctx, &hm_gens, &hm_removable, &mut warnings)?;

            for g in hm_removable {
                let size = hm_sizes.get(&g.number).copied().unwrap_or(0);
                let date_str = g.created_at.format("%Y-%m-%d %H:%M UTC");
                items.push(ScanItem {
                    id: format!("generations:hm:{}", g.number),
                    title: format!("Home Manager generation #{}", g.number),
                    description: format!("Created {date_str} ({})", g.path.display()),
                    path: Some(g.path),
                    size_bytes: size,
                    size_estimated: true,
                    risk_level: RiskLevel::Moderate,
                    selected_by_default: true,
                    opt_in: None,
                    requires_root: false,
                });
            }
        }

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !report.available {
            return Ok(session.finish());
        }

        let mut selected_sys = Vec::new();
        let mut selected_hm = Vec::new();

        for item in &report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            if let Some(num_str) = item.id.strip_prefix("generations:system:") {
                if let Ok(num) = num_str.parse::<u64>() {
                    selected_sys.push((num, item.clone()));
                }
            } else if let Some(num_str) = item.id.strip_prefix("generations:hm:")
                && let Ok(num) = num_str.parse::<u64>()
            {
                selected_hm.push((num, item.clone()));
            }
        }

        // Home Manager generations (unprivileged)
        if !selected_hm.is_empty() {
            let hm_dir = Self::resolve_hm_dir(&ctx.scan)
                .unwrap_or_else(|| ctx.scan.paths.hm_profiles_dir.clone());
            let hm_profile = hm_dir.join("home-manager");
            let mut hm_nums: Vec<u64> = selected_hm.iter().map(|(n, _)| *n).collect();
            hm_nums.sort_unstable();

            let nix_env_bin = resolve_nix_bin(
                ctx.scan.runner.as_ref(),
                &ctx.scan.paths.home_dir,
                &ctx.scan.paths.xdg_state_home,
                "nix-env",
            )
            .unwrap_or_else(|| "nix-env".to_string());
            let nix_gc_bin = resolve_nix_bin(
                ctx.scan.runner.as_ref(),
                &ctx.scan.paths.home_dir,
                &ctx.scan.paths.xdg_state_home,
                "nix-collect-garbage",
            )
            .unwrap_or_else(|| "nix-collect-garbage".to_string());

            let mut delete_args = vec![
                "--profile".to_string(),
                hm_profile.to_string_lossy().into_owned(),
                "--delete-generations".to_string(),
            ];
            for n in &hm_nums {
                delete_args.push(n.to_string());
            }
            let delete_cmd = CommandSpec::new(nix_env_bin.clone(), delete_args.clone(), false);
            let gc_cmd = CommandSpec::new(nix_gc_bin.clone(), Vec::<String>::new(), false);
            let cmd_summary = format!(
                "{}; {}",
                delete_cmd.display_command(),
                gc_cmd.display_command()
            );

            if dry_run {
                session.log(format!("[dry-run] Would execute: {cmd_summary}"));
                for (_, item) in &selected_hm {
                    session.record_dry_run(
                        item.id.clone(),
                        item.title.clone(),
                        item.size_bytes,
                        true,
                        Some(cmd_summary.clone()),
                        format!("[dry-run] Would remove {} ({})", item.title, item.id),
                    );
                }
            } else {
                let arg_refs: Vec<&str> = delete_args.iter().map(String::as_str).collect();
                match ctx.scan.runner.run(&nix_env_bin, &arg_refs) {
                    Ok(_) => {
                        session.log(format!("Executed: {}", delete_cmd.display_command()));
                        match ctx.scan.runner.run(&nix_gc_bin, &[]) {
                            Ok(gc_out) => {
                                session.log(format!("Executed: {nix_gc_bin} (user)"));
                                if !gc_out.stdout.trim().is_empty() {
                                    session.log(gc_out.stdout.trim().to_string());
                                }
                                for (_, item) in &selected_hm {
                                    session.record_cleaned(
                                        item.id.clone(),
                                        item.title.clone(),
                                        item.size_bytes,
                                        true,
                                        Some(cmd_summary.clone()),
                                        format!("Removed {}", item.title),
                                    );
                                }
                            }
                            Err(err) => {
                                let detail = append_daemon_hint_if_needed(&err, ctx.scan.platform);
                                let msg = format!(
                                    "Home Manager generations were deleted, but nix-collect-garbage failed: {detail}"
                                );
                                for (_, item) in &selected_hm {
                                    session.record_failed(
                                        item.id.clone(),
                                        item.title.clone(),
                                        true,
                                        Some(cmd_summary.clone()),
                                        msg.clone(),
                                    );
                                }
                            }
                        }
                    }
                    Err(err) => {
                        let msg = append_daemon_hint_if_needed(&err, ctx.scan.platform);
                        for (_, item) in &selected_hm {
                            session.record_failed(
                                item.id.clone(),
                                item.title.clone(),
                                true,
                                Some(cmd_summary.clone()),
                                msg.clone(),
                            );
                        }
                    }
                }
            }
        }

        // System generations (privileged)
        if !selected_sys.is_empty() {
            let mut sys_nums: Vec<u64> = selected_sys.iter().map(|(n, _)| *n).collect();
            sys_nums.sort_unstable();

            let cmds = Self::build_system_commands(&ctx.scan, &sys_nums);
            let has_switch = cmds
                .iter()
                .any(|c| c.program.ends_with("switch-to-configuration"));
            let task_desc = if has_switch {
                format!(
                    "Delete {} system generation(s), run system GC, and refresh boot menu",
                    selected_sys.len()
                )
            } else {
                format!(
                    "Delete {} system generation(s) and run system GC",
                    selected_sys.len()
                )
            };
            let backend = session.privilege_backend();
            let queue_log = format!(
                "Queued privileged system generation cleanup ({} generation(s)) for single {backend} batch",
                selected_sys.len()
            );
            let pending: Vec<PendingAction> = selected_sys
                .into_iter()
                .map(|(_, item)| PendingAction {
                    item_id: item.id,
                    description: item.title,
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: true,
                })
                .collect();

            session.submit_privileged(
                "generations:system:batch",
                task_desc,
                cmds,
                pending,
                Some(queue_log),
            );
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use chrono::Duration;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    fn make_gen(num: u64, days_ago: i64, is_current: bool, now: DateTime<Utc>) -> Generation {
        Generation {
            number: num,
            path: PathBuf::from(format!("/nix/var/nix/profiles/system-{num}-link")),
            target: PathBuf::from(format!("/nix/store/fake-{num}")),
            created_at: now - Duration::days(days_ago),
            is_current,
        }
    }

    #[test]
    fn retention_never_removes_active_generation_and_respects_keep_and_days() {
        let now = Utc::now();
        let gens = vec![
            make_gen(10, 1, false, now),
            make_gen(9, 2, true, now),
            make_gen(8, 5, false, now),
            make_gen(7, 15, false, now),
            make_gen(6, 45, false, now),
        ];

        // keep last 3 -> removes 7 and 6
        let removable_keep = GenerationsModule::select_removable_generations(
            &gens,
            &RetentionPolicy {
                keep_generations: Some(3),
                older_than_days: None,
            },
            now,
        );
        let nums: Vec<u64> = removable_keep.iter().map(|g| g.number).collect();
        assert_eq!(nums, vec![7, 6]);

        // keep last 1 while #9 is active & #10 is newer -> active #9 must STILL be protected!
        let removable_keep1 = GenerationsModule::select_removable_generations(
            &gens,
            &RetentionPolicy {
                keep_generations: Some(1),
                older_than_days: None,
            },
            now,
        );
        let nums1: Vec<u64> = removable_keep1.iter().map(|g| g.number).collect();
        assert!(!nums1.contains(&9));
        assert_eq!(nums1, vec![8, 7, 6]);

        // keep last 2 AND older than 30 days -> only #6 is both outside top 2 and >30d old
        let removable_both = GenerationsModule::select_removable_generations(
            &gens,
            &RetentionPolicy {
                keep_generations: Some(2),
                older_than_days: Some(30),
            },
            now,
        );
        assert_eq!(
            removable_both.iter().map(|g| g.number).collect::<Vec<_>>(),
            vec![6]
        );
    }

    #[test]
    fn scans_temp_profiles_and_computes_exclusive_closure_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        fs::create_dir_all(&sys_dir).unwrap();

        let link1 = sys_dir.join("system-1-link");
        let link2 = sys_dir.join("system-2-link");
        let link3 = sys_dir.join("system-3-link");
        symlink("/nix/store/aaaa-sys1", &link1).unwrap();
        symlink("/nix/store/bbbb-sys2", &link2).unwrap();
        symlink("/nix/store/cccc-sys3", &link3).unwrap();
        symlink("system-3-link", sys_dir.join("system")).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("nix")
                .on_command(
                    "nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &link1.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok(
                        "/nix/store/shared\t1000\n/nix/store/only-old\t5000\n",
                    )),
                )
                .on_command(
                    "nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &link3.to_string_lossy(),
                        &link2.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok(
                        "/nix/store/shared\t1000\n/nix/store/only-new\t8000\n",
                    )),
                ),
        );

        let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        ctx.paths.system_profiles_dir = sys_dir;
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(2),
            older_than_days: None,
        };

        let report = GenerationsModule::new().scan(&ctx).expect("scan");
        assert!(report.available);
        assert!(report.requires_root);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].id, "generations:system:1");
        assert_eq!(report.items[0].size_bytes, 5000);
    }

    #[test]
    fn reports_unavailable_when_no_nix_or_profiles_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx =
            ScanContext::for_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf());

        let report = GenerationsModule::new().scan(&ctx).expect("scan");
        assert!(!report.available);
        assert!(!report.requires_root);
        assert!(report.items.is_empty());
        let reason = report.unavailable_reason.expect("unavailable_reason");
        assert!(reason.contains("Nix is not installed"));

        let clean = GenerationsModule::new()
            .clean(&CleanContext::new(ctx), false)
            .expect("clean");
        assert!(clean.actions.is_empty());
        assert!(clean.errors.is_empty());
    }

    #[test]
    fn reports_unavailable_when_standalone_nix_has_no_system_or_hm_profiles() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("nix_store")).unwrap();
        let runner = Arc::new(MockCommandRunner::new().with_available("nix"));
        let ctx = ScanContext::for_home(runner, dir.path().to_path_buf());

        let report = GenerationsModule::new().scan(&ctx).expect("scan");
        assert!(!report.available);
        assert!(!report.requires_root);
        assert!(report.items.is_empty());
        assert_eq!(
            report.unavailable_reason.as_deref(),
            Some("No NixOS / nix-darwin system or Home Manager profiles found on this host")
        );
    }

    #[test]
    fn supports_standalone_home_manager_on_non_nixos_without_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let custom_state = dir.path().join("custom-state");
        let hm_dir = custom_state.join("nix/profiles");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&hm_dir).unwrap();

        let hm1 = hm_dir.join("home-manager-1-link");
        let hm2 = hm_dir.join("home-manager-2-link");
        symlink("/nix/store/1111-hm1", &hm1).unwrap();
        symlink("/nix/store/2222-hm2", &hm2).unwrap();
        symlink("home-manager-2-link", hm_dir.join("home-manager")).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("/nix/var/nix/profiles/default/bin/nix")
                .with_available("/nix/var/nix/profiles/default/bin/nix-env")
                .with_available("/nix/var/nix/profiles/default/bin/nix-collect-garbage")
                .on_command(
                    "/nix/var/nix/profiles/default/bin/nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &hm1.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok("/nix/store/hm1-only\t25000\n")),
                )
                .on_command(
                    "/nix/var/nix/profiles/default/bin/nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &hm2.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok("/nix/store/hm2-only\t40000\n")),
                ),
        );

        let mut ctx = ScanContext::for_home(runner.clone(), home);
        ctx.paths.xdg_state_home = custom_state;
        ctx.paths.hm_profiles_dir = hm_dir;
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let module = GenerationsModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(!scan.requires_root);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "generations:hm:1");
        assert!(!scan.items[0].requires_root);
        assert_eq!(scan.items[0].size_bytes, 25000);

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        assert_eq!(clean.bytes_reclaimed, 25000);
        assert!(runner.recorded_privileged_batches().is_empty());
        assert!(
            runner
                .recorded_commands()
                .iter()
                .any(|(prog, _)| prog == "/nix/var/nix/profiles/default/bin/nix-env")
        );
    }

    #[test]
    fn reports_available_with_zero_items_when_only_active_generation_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hm_dir = dir.path().join(".local/state/nix/profiles");
        fs::create_dir_all(&hm_dir).unwrap();
        let hm1 = hm_dir.join("home-manager-1-link");
        symlink("/nix/store/1111-hm1", &hm1).unwrap();
        symlink("home-manager-1-link", hm_dir.join("home-manager")).unwrap();

        let runner = Arc::new(MockCommandRunner::new().with_available("nix-env"));
        let ctx = ScanContext::for_home(runner, dir.path().to_path_buf());

        let report = GenerationsModule::new().scan(&ctx).expect("scan");
        assert!(report.available);
        assert!(report.unavailable_reason.is_none());
        assert!(!report.requires_root);
        assert!(report.items.is_empty());
    }

    #[test]
    fn supports_nix_darwin_system_generations_without_switch_to_configuration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        fs::create_dir_all(&sys_dir).unwrap();

        let s1 = sys_dir.join("system-1-link");
        let s2 = sys_dir.join("system-2-link");
        symlink("/nix/store/aaaa-darwin1", &s1).unwrap();
        symlink("/nix/store/bbbb-darwin2", &s2).unwrap();
        symlink("system-2-link", sys_dir.join("system")).unwrap();

        let nix_bin = "/run/current-system/sw/bin/nix";
        let nix_env_bin = "/run/current-system/sw/bin/nix-env";
        let nix_gc_bin = "/run/current-system/sw/bin/nix-collect-garbage";
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available_all([nix_bin, nix_env_bin, nix_gc_bin])
                .on_command(
                    nix_bin,
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &s1.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok("/nix/store/darwin1-only\t90000\n")),
                )
                .on_command(
                    nix_bin,
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &s2.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok("/nix/store/darwin2-only\t120000\n")),
                ),
        );

        let mut ctx = ScanContext::for_macos_home(runner.clone(), dir.path().to_path_buf());
        ctx.paths.system_profiles_dir = sys_dir.clone();
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let module = GenerationsModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.requires_root);
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].id, "generations:system:1");
        assert_eq!(scan.items[0].size_bytes, 90000);

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        assert_eq!(clean.bytes_reclaimed, 90000);

        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].len(), 2);
        assert_eq!(batches[0][0].program, nix_env_bin);
        assert_eq!(batches[0][1].program, nix_gc_bin);
        assert!(
            !batches[0]
                .iter()
                .any(|c| c.program.contains("switch-to-configuration"))
        );
    }

    #[test]
    fn protects_booted_system_and_handles_extreme_days_and_failed_kept_closure() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        let store_dir = dir.path().join("store");
        fs::create_dir_all(&sys_dir).unwrap();
        let booted_store = store_dir.join("aaaa-sys1");
        let next_store = store_dir.join("bbbb-sys2");
        fs::create_dir_all(&booted_store).unwrap();
        fs::create_dir_all(&next_store).unwrap();

        let s1 = sys_dir.join("system-1-link");
        let s2 = sys_dir.join("system-2-link");
        symlink(&booted_store, &s1).unwrap();
        symlink(&next_store, &s2).unwrap();
        // `nixos-rebuild boot` updated `system` to #2, while host is still booted in #1
        symlink("system-2-link", sys_dir.join("system")).unwrap();
        let booted_link = dir.path().join("booted-system");
        symlink(&booted_store, &booted_link).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("nix")
                .with_available("nix-env"),
        );
        let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        ctx.paths.system_profiles_dir = sys_dir;
        ctx.paths.booted_system_path = booted_link;
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let scan = GenerationsModule::new().scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(
            scan.items.is_empty(),
            "booted generation #1 must be protected"
        );
        assert!(
            !scan.requires_root,
            "zero removable system items must not require root"
        );

        // Extreme older_than_days must never panic or wrap negative into deleting everything
        let now = Utc::now();
        let gens = vec![make_gen(2, 1, true, now), make_gen(1, 2, false, now)];
        assert!(
            GenerationsModule::select_removable_generations(
                &gens,
                &RetentionPolicy {
                    keep_generations: Some(1),
                    older_than_days: Some(u64::MAX),
                },
                now,
            )
            .is_empty()
        );

        // If active symlink is missing (no is_current), keep=0 still preserves newest generation
        let no_active = vec![make_gen(2, 10, false, now), make_gen(1, 20, false, now)];
        let removable = GenerationsModule::select_removable_generations(
            &no_active,
            &RetentionPolicy {
                keep_generations: Some(0),
                older_than_days: None,
            },
            now,
        );
        assert_eq!(
            removable.iter().map(|g| g.number).collect::<Vec<_>>(),
            vec![1]
        );
    }

    #[test]
    fn failed_kept_closure_query_does_not_overestimate_exclusive_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sys_dir = dir.path().join("profiles");
        fs::create_dir_all(&sys_dir).unwrap();
        let s1 = sys_dir.join("system-1-link");
        let s2 = sys_dir.join("system-2-link");
        symlink("/nix/store/aaaa-sys1", &s1).unwrap();
        symlink("/nix/store/bbbb-sys2", &s2).unwrap();
        symlink("system-2-link", sys_dir.join("system")).unwrap();

        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("nix")
                .on_command(
                    "nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &s1.to_string_lossy(),
                    ],
                    Ok(CommandOutput::ok("/nix/store/shared\t999999\n")),
                )
                .on_command(
                    "nix",
                    &[
                        "--extra-experimental-features",
                        "nix-command",
                        "path-info",
                        "-r",
                        "-s",
                        &s2.to_string_lossy(),
                    ],
                    Err("nix daemon error".to_string()),
                ),
        );
        let mut ctx = ScanContext::for_home(runner, dir.path().to_path_buf());
        ctx.paths.system_profiles_dir = sys_dir;
        ctx.policy.retention = RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: None,
        };

        let scan = GenerationsModule::new().scan(&ctx).expect("scan");
        assert_eq!(scan.items.len(), 1);
        assert_eq!(scan.items[0].size_bytes, 0);
        assert!(!scan.warnings.is_empty());
    }
}
