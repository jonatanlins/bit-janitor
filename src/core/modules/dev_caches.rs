use crate::core::command::CommandSpec;
use crate::core::error::Result;
use crate::core::safety::{measure_path_bytes, safe_remove_dir_contents};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, RiskLevel,
    ScanContext, ScanItem, ScanReport,
};
use std::path::PathBuf;

struct CacheTarget {
    id_suffix: &'static str,
    title: &'static str,
    description: &'static str,
    rel_dirs: &'static [&'static str],
    native_cmd: Option<(&'static [&'static str], &'static [&'static str])>,
}

const CACHE_TARGETS: &[CacheTarget] = &[
    CacheTarget {
        id_suffix: "nix",
        title: "Nix flake & evaluation cache",
        description: "Cached Nix flake tarballs, fetcher metadata, and evaluation cache (~/.cache/nix)",
        rel_dirs: &[".cache/nix"],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "thumbnails",
        title: "Desktop thumbnails cache",
        description: "Freedesktop image/video thumbnails (~/.cache/thumbnails)",
        rel_dirs: &[".cache/thumbnails"],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "uv",
        title: "uv Python package cache",
        description: "uv wheel/archive cache (~/.cache/uv)",
        rel_dirs: &[".cache/uv"],
        native_cmd: Some((&["uv"], &["cache", "clean"])),
    },
    CacheTarget {
        id_suffix: "npm",
        title: "npm cache",
        description: "Node.js npm HTTP & tarball cache (~/.npm, ~/.cache/npm)",
        rel_dirs: &[".npm", ".cache/npm"],
        native_cmd: Some((&["npm"], &["cache", "clean", "--force"])),
    },
    CacheTarget {
        id_suffix: "pnpm",
        title: "pnpm store cache",
        description: "Unreferenced pnpm content-addressable store packages",
        rel_dirs: &[".local/share/pnpm/store", ".cache/pnpm"],
        native_cmd: Some((&["pnpm"], &["store", "prune"])),
    },
    CacheTarget {
        id_suffix: "cargo",
        title: "Cargo registry & git cache",
        description: "Downloaded crate archives, unpacked registry sources, and git checkouts (preserves ~/.cargo/bin)",
        rel_dirs: &[
            ".cargo/registry/cache",
            ".cargo/registry/src",
            ".cargo/git/checkouts",
            ".cargo/git/db",
        ],
        native_cmd: None,
    },
    CacheTarget {
        id_suffix: "go",
        title: "Go build & module cache",
        description: "Go compiler build cache and downloaded module cache",
        rel_dirs: &[".cache/go-build", "go/pkg/mod/cache"],
        native_cmd: Some((&["go"], &["clean", "-cache", "-modcache"])),
    },
    CacheTarget {
        id_suffix: "pip",
        title: "pip Python cache",
        description: "pip HTTP and wheel cache (~/.cache/pip)",
        rel_dirs: &[".cache/pip"],
        native_cmd: Some((&["pip", "pip3"], &["cache", "purge"])),
    },
];

/// Cleaner module for user & developer caches (`dev_caches`).
#[derive(Debug, Default)]
pub struct DevCachesModule;

impl DevCachesModule {
    pub fn new() -> Self {
        Self
    }

    fn resolve_dirs(ctx: &ScanContext, target: &CacheTarget) -> Vec<PathBuf> {
        target
            .rel_dirs
            .iter()
            .map(|rel| ctx.home_dir.join(rel))
            .filter(|p| p.exists())
            .collect()
    }

    fn resolve_native_cmd<'a>(
        ctx: &ScanContext,
        target: &'a CacheTarget,
    ) -> Option<(&'a str, &'a [&'static str])> {
        let (programs, args) = target.native_cmd?;
        programs
            .iter()
            .copied()
            .find(|prog| ctx.runner.command_exists(prog))
            .map(|prog| (prog, args))
    }
}

impl CleanerModule for DevCachesModule {
    fn id(&self) -> &'static str {
        "dev_caches"
    }

    fn name(&self) -> &'static str {
        "Developer & User Caches"
    }

    fn description(&self) -> &'static str {
        "Clears Nix evaluation, thumbnail, uv, npm, pnpm, Cargo, Go, and pip caches safely"
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let mut items = Vec::new();

        for target in CACHE_TARGETS {
            let dirs = Self::resolve_dirs(ctx, target);
            if dirs.is_empty() {
                continue;
            }
            let total_size: u64 = dirs.iter().map(|d| measure_path_bytes(d)).sum();
            if total_size == 0 {
                continue;
            }

            let primary_path = dirs.first().cloned();
            items.push(ScanItem {
                id: format!("dev_caches:{}", target.id_suffix),
                title: target.title.to_string(),
                description: target.description.to_string(),
                path: primary_path,
                size_bytes: total_size,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: false,
            });
        }

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            risk_level: self.risk_level(),
            requires_root: self.requires_root(),
            available: true,
            unavailable_reason: None,
            items,
            warnings: Vec::new(),
        })
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }

            let Some(suffix) = item.id.strip_prefix("dev_caches:") else {
                continue;
            };
            let Some(target) = CACHE_TARGETS.iter().find(|t| t.id_suffix == suffix) else {
                continue;
            };

            let dirs = Self::resolve_dirs(&ctx.scan, target);

            if let Some((prog, args)) = Self::resolve_native_cmd(&ctx.scan, target) {
                let spec = CommandSpec::new(prog, args.iter().copied(), false);
                let cmd_display = spec.display_command();

                if dry_run {
                    logs.push(format!("[dry-run] Would execute: {cmd_display}"));
                    bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                        command: Some(cmd_display),
                        status: ActionStatus::DryRun,
                    });
                } else {
                    match ctx.scan.runner.run(prog, args) {
                        Ok(out) => {
                            logs.push(format!("Executed: {cmd_display}"));
                            if !out.stdout.trim().is_empty() {
                                logs.push(out.stdout.trim().to_string());
                            }
                            let remaining: u64 = dirs.iter().map(|d| measure_path_bytes(d)).sum();
                            let freed = item.size_bytes.saturating_sub(remaining);
                            let reported = if freed > 0 { freed } else { item.size_bytes };
                            bytes_reclaimed = bytes_reclaimed.saturating_add(reported);
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: reported,
                                bytes_estimated: freed == 0,
                                command: Some(cmd_display),
                                status: ActionStatus::Cleaned,
                            });
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            errors.push(msg.clone());
                            actions.push(CleanActionResult {
                                item_id: item.id.clone(),
                                description: item.title.clone(),
                                bytes_reclaimed: 0,
                                bytes_estimated: false,
                                command: Some(cmd_display),
                                status: ActionStatus::Failed(msg),
                            });
                        }
                    }
                }
            } else {
                let dir_list = dirs
                    .iter()
                    .map(|d| d.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                let cmd_note = format!("clear contents of {dir_list}");

                if dry_run {
                    logs.push(format!("[dry-run] Would {cmd_note}"));
                    bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: false,
                        command: Some(cmd_note),
                        status: ActionStatus::DryRun,
                    });
                } else {
                    let mut dir_freed = 0u64;
                    let mut failed_err: Option<String> = None;
                    for d in &dirs {
                        match safe_remove_dir_contents(d) {
                            Ok(n) => dir_freed = dir_freed.saturating_add(n),
                            Err(err) => {
                                failed_err = Some(err.to_string());
                                break;
                            }
                        }
                    }

                    if let Some(msg) = failed_err {
                        errors.push(msg.clone());
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: dir_freed,
                            bytes_estimated: false,
                            command: Some(cmd_note),
                            status: ActionStatus::Failed(msg),
                        });
                    } else {
                        logs.push(format!("Cleared: {dir_list}"));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(dir_freed);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: dir_freed,
                            bytes_estimated: false,
                            command: Some(cmd_note),
                            status: ActionStatus::Cleaned,
                        });
                    }
                }
            }
        }

        Ok(CleanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            dry_run,
            actions,
            bytes_reclaimed,
            logs,
            errors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::MockCommandRunner;
    use chrono::Utc;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn cleans_cargo_cache_without_touching_cargo_bin() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();

        let cargo_cache = home.join(".cargo/registry/cache");
        let cargo_bin = home.join(".cargo/bin");
        fs::create_dir_all(&cargo_cache).unwrap();
        fs::create_dir_all(&cargo_bin).unwrap();
        fs::write(cargo_cache.join("serde-1.0.crate"), vec![0u8; 4096]).unwrap();
        fs::write(cargo_bin.join("keep-me"), b"binary").unwrap();

        let runner = Arc::new(MockCommandRunner::new());
        let scan_ctx = ScanContext {
            runner,
            home_dir: home.to_path_buf(),
            system_profiles_dir: home.join("sys"),
            hm_profiles_dir: home.join("hm"),
            legacy_hm_profiles_dir: None,
            switch_to_configuration_bin: home.join("stc"),
            tmp_dirs: vec![],
            retention: Default::default(),
            gc_root_max_depth: 4,
            journal_vacuum_size: "200M".to_string(),
            tmp_min_age_days: 7,
            now: Utc::now(),
        };

        let clean_ctx = CleanContext::new(scan_ctx);
        let report = DevCachesModule::new()
            .clean(&clean_ctx, false)
            .expect("clean");
        assert_eq!(report.bytes_reclaimed, 4096);
        assert!(cargo_bin.join("keep-me").exists());
        assert!(!cargo_cache.join("serde-1.0.crate").exists());
    }
}
