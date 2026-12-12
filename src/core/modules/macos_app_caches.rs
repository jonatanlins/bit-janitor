use crate::core::command::HostPlatform;
use crate::core::error::Result;
use crate::core::safety::{
    assert_safe_user_clean_dir, canonical_or_normalized, measure_path_bytes,
    safe_remove_dir_contents,
};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, ModuleCategory,
    RiskLevel, ScanContext, ScanItem, ScanReport,
};
use std::fs;
use std::path::PathBuf;

struct AllowlistedTarget {
    id_suffix: &'static str,
    title: &'static str,
    description: &'static str,
    rel_paths: &'static [&'static str],
}

/// Strictly allowlisted macOS browser, editor, app, and log cache leaves.
/// Never contains `~/Library/Caches`, `~/Library/Logs`, `com.apple.Safari`, wildcards,
/// or paths managed by `dev_caches`, `homebrew`, or `xcode`.
const ALLOWLISTED_TARGETS: &[AllowlistedTarget] = &[
    AllowlistedTarget {
        id_suffix: "chrome",
        title: "Google Chrome cache",
        description: "HTTP and compiled shader/code caches under ~/Library/Caches/Google/Chrome",
        rel_paths: &[
            "Library/Caches/Google/Chrome/Default/Cache",
            "Library/Caches/Google/Chrome/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "brave",
        title: "Brave Browser cache",
        description: "HTTP and code caches under ~/Library/Caches/BraveSoftware/Brave-Browser",
        rel_paths: &[
            "Library/Caches/BraveSoftware/Brave-Browser/Default/Cache",
            "Library/Caches/BraveSoftware/Brave-Browser/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "firefox",
        title: "Firefox cache",
        description: "Firefox disk cache under ~/Library/Caches/Firefox",
        rel_paths: &["Library/Caches/Firefox"],
    },
    AllowlistedTarget {
        id_suffix: "edge",
        title: "Microsoft Edge cache",
        description: "HTTP and code caches under ~/Library/Caches/Microsoft Edge",
        rel_paths: &[
            "Library/Caches/Microsoft Edge/Default/Cache",
            "Library/Caches/Microsoft Edge/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "vivaldi",
        title: "Vivaldi cache",
        description: "HTTP and code caches under ~/Library/Caches/Vivaldi",
        rel_paths: &[
            "Library/Caches/Vivaldi/Default/Cache",
            "Library/Caches/Vivaldi/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "arc",
        title: "Arc Browser cache",
        description: "HTTP and code caches under ~/Library/Caches/company.thebrowser.Browser",
        rel_paths: &[
            "Library/Caches/company.thebrowser.Browser/Default/Cache",
            "Library/Caches/company.thebrowser.Browser/Default/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "vscode",
        title: "Visual Studio Code cache",
        description: "VS Code GPU/CachedData/updater caches (preserves extensions and settings)",
        rel_paths: &[
            "Library/Application Support/Code/Cache",
            "Library/Application Support/Code/CachedData",
            "Library/Application Support/Code/Code Cache",
            "Library/Caches/com.microsoft.VSCode.ShipIt",
        ],
    },
    AllowlistedTarget {
        id_suffix: "jetbrains",
        title: "JetBrains IDEs cache & logs",
        description: "JetBrains index caches and logs in ~/Library/Caches/JetBrains and ~/Library/Logs/JetBrains",
        rel_paths: &["Library/Caches/JetBrains", "Library/Logs/JetBrains"],
    },
    AllowlistedTarget {
        id_suffix: "zed",
        title: "Zed editor cache",
        description: "Zed cache files in ~/Library/Caches/Zed",
        rel_paths: &["Library/Caches/Zed"],
    },
    AllowlistedTarget {
        id_suffix: "slack",
        title: "Slack desktop cache",
        description: "Slack Electron/updater caches in ~/Library/Caches/com.tinyspeck.slackmacgap*",
        rel_paths: &[
            "Library/Caches/com.tinyspeck.slackmacgap",
            "Library/Caches/com.tinyspeck.slackmacgap.ShipIt",
        ],
    },
    AllowlistedTarget {
        id_suffix: "discord",
        title: "Discord desktop cache",
        description: "Discord Electron caches in ~/Library/Application Support/discord/{Cache,Code Cache}",
        rel_paths: &[
            "Library/Application Support/discord/Cache",
            "Library/Application Support/discord/Code Cache",
        ],
    },
    AllowlistedTarget {
        id_suffix: "spotify",
        title: "Spotify audio/image cache",
        description: "Offline media cache in ~/Library/Caches/com.spotify.client",
        rel_paths: &["Library/Caches/com.spotify.client"],
    },
    AllowlistedTarget {
        id_suffix: "logs",
        title: "Safe developer & diagnostic logs",
        description: "Allowlisted logs in ~/Library/Logs/{Homebrew,DiagnosticReports,CoreSimulator}",
        rel_paths: &[
            "Library/Logs/Homebrew",
            "Library/Logs/DiagnosticReports",
            "Library/Logs/CoreSimulator",
        ],
    },
];

/// Cleaner module for strictly allowlisted macOS application caches and logs (`macos_caches`).
#[derive(Debug, Default)]
pub struct MacOsAppCachesModule;

impl MacOsAppCachesModule {
    pub fn new() -> Self {
        Self
    }

    fn resolve_target_dirs(
        ctx: &ScanContext,
        target: &AllowlistedTarget,
        warnings: &mut Vec<String>,
    ) -> Vec<PathBuf> {
        let mut resolved = Vec::new();
        let mut seen_canon = Vec::new();

        for rel in target.rel_paths {
            let path = ctx.home_dir.join(rel);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                warnings.push(format!(
                    "Skipping allowlisted cache path {} because it is a symlink",
                    path.display()
                ));
                continue;
            }
            if !meta.is_dir() {
                continue;
            }
            if let Err(err) = assert_safe_user_clean_dir(&path, &ctx.home_dir) {
                warnings.push(format!(
                    "Skipped unsafe allowlisted cache path {}: {err}",
                    path.display()
                ));
                continue;
            }
            let canon = canonical_or_normalized(&path);
            if !seen_canon.contains(&canon) {
                seen_canon.push(canon);
                resolved.push(path);
            }
        }

        resolved
    }

    fn scan_report(
        &self,
        available: bool,
        unavailable_reason: Option<String>,
        items: Vec<ScanItem>,
        warnings: Vec<String>,
    ) -> ScanReport {
        ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            category: self.category(),
            retention_mode: self.retention_mode(),
            risk_level: self.risk_level(),
            requires_root: false,
            available,
            unavailable_reason,
            items,
            warnings,
        }
    }
}

impl CleanerModule for MacOsAppCachesModule {
    fn id(&self) -> &'static str {
        "macos_caches"
    }

    fn name(&self) -> &'static str {
        "macOS App Caches & Logs"
    }

    fn short_name(&self) -> &'static str {
        "macOS Caches"
    }

    fn description(&self) -> &'static str {
        "Safely cleans allowlisted browser, IDE, app, and diagnostic caches/logs without touching ~/Library/Caches as a whole"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::User
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::MacOs {
            return Ok(self.scan_report(
                false,
                Some("macOS app cache allowlist is only enabled on macOS".to_string()),
                Vec::new(),
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();

        for target in ALLOWLISTED_TARGETS {
            let dirs = Self::resolve_target_dirs(ctx, target, &mut warnings);
            if dirs.is_empty() {
                continue;
            }
            let total_bytes: u64 = dirs.iter().map(|d| measure_path_bytes(d)).sum();
            if total_bytes == 0 {
                continue;
            }
            items.push(ScanItem {
                id: format!("macos_caches:{}", target.id_suffix),
                title: target.title.to_string(),
                description: target.description.to_string(),
                path: dirs.first().cloned(),
                size_bytes: total_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                requires_root: false,
            });
        }

        Ok(self.scan_report(true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        if !scan_report.available {
            return Ok(CleanReport {
                module_id: self.id().to_string(),
                module_name: self.name().to_string(),
                dry_run,
                actions,
                bytes_reclaimed,
                logs,
                errors,
            });
        }

        for item in &scan_report.items {
            if !ctx.is_selected(item) {
                continue;
            }
            let Some(suffix) = item.id.strip_prefix("macos_caches:") else {
                continue;
            };
            let Some(target) = ALLOWLISTED_TARGETS.iter().find(|t| t.id_suffix == suffix) else {
                continue;
            };

            let mut resolve_warnings = Vec::new();
            let dirs = Self::resolve_target_dirs(&ctx.scan, target, &mut resolve_warnings);
            if dirs.is_empty() {
                continue;
            }

            let dir_list = dirs
                .iter()
                .map(|d| d.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let note = format!("clear allowlisted cache contents of {dir_list}");

            if dry_run {
                logs.push(format!("[dry-run] Would {note}"));
                bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: false,
                    command: Some(note),
                    status: ActionStatus::DryRun,
                });
            } else {
                let mut freed = 0u64;
                let mut failed_err: Option<String> = None;
                for dir in &dirs {
                    match safe_remove_dir_contents(dir) {
                        Ok(n) => freed = freed.saturating_add(n),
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
                        bytes_reclaimed: freed,
                        bytes_estimated: false,
                        command: Some(note),
                        status: ActionStatus::Failed(msg),
                    });
                } else {
                    logs.push(format!("Cleared: {dir_list}"));
                    bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                    actions.push(CleanActionResult {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: freed,
                        bytes_estimated: false,
                        command: Some(note),
                        status: ActionStatus::Cleaned,
                    });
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
    use std::os::unix::fs::symlink;
    use std::path::Path;
    use std::sync::Arc;

    #[test]
    fn allowlist_invariants_forbid_wildcards_blanket_library_safari_and_overlaps() {
        let forbidden_overlaps = [
            "Library/Caches/Homebrew",
            "Library/Developer/Xcode",
            "Library/Caches/pip",
            "Library/Caches/uv",
            "Library/Caches/go-build",
            "Library/Caches/Yarn",
            "Library/Caches/pnpm",
            "Library/pnpm/store",
        ];

        for target in ALLOWLISTED_TARGETS {
            assert!(!target.rel_paths.is_empty());
            for rel in target.rel_paths {
                assert!(!rel.contains('*'), "wildcard in allowlist: {rel}");
                assert!(!rel.contains('?'), "glob in allowlist: {rel}");
                assert!(!rel.contains(".."), "traversal in allowlist: {rel}");
                assert!(
                    !rel.contains("com.apple.Safari"),
                    "TCC Safari container must not be in allowlist: {rel}"
                );
                let components: Vec<_> = Path::new(rel).components().collect();
                assert!(
                    components.len() >= 3,
                    "allowlist path too shallow (must never target ~/Library/Caches or ~/Library/Logs directly): {rel}"
                );
                assert!(
                    rel.starts_with("Library/Caches/")
                        || rel.starts_with("Library/Logs/")
                        || rel.starts_with("Library/Application Support/"),
                    "unexpected allowlist prefix: {rel}"
                );
                for overlap in forbidden_overlaps {
                    assert!(
                        !rel.starts_with(overlap),
                        "allowlist overlaps dedicated module path `{overlap}`: {rel}"
                    );
                }
            }
        }
    }

    #[test]
    fn cleans_only_allowlisted_caches_leaving_unlisted_apps_safari_and_symlinks_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("Users/alice");

        let chrome_cache = home.join("Library/Caches/Google/Chrome/Default/Cache/data_0");
        let vscode_cache = home.join("Library/Application Support/Code/Cache/index.dat");
        let vscode_ext = home.join("Library/Application Support/Code/extensions/ext.vsix");
        let brew_log = home.join("Library/Logs/Homebrew/install.log");
        let safari_db = home.join("Library/Caches/com.apple.Safari/Cache.db");
        let unlisted_cache = home.join("Library/Caches/UnlistedApp/data.bin");
        let unlisted_log = home.join("Library/Logs/Unlisted.log");
        let symlink_target = dir.path().join("outside-zed");
        let symlink_keep = symlink_target.join("precious.bin");

        for (p, sz) in [
            (&chrome_cache, 1024usize),
            (&vscode_cache, 2048),
            (&vscode_ext, 512),
            (&brew_log, 256),
            (&safari_db, 4096),
            (&unlisted_cache, 4096),
            (&unlisted_log, 128),
        ] {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, vec![0u8; sz]).unwrap();
        }
        fs::create_dir_all(&symlink_target).unwrap();
        fs::write(&symlink_keep, b"do-not-delete").unwrap();
        symlink(&symlink_target, home.join("Library/Caches/Zed")).unwrap();

        let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
        let module = MacOsAppCachesModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.warnings.iter().any(|w| w.contains("symlink")));
        assert!(!scan.items.iter().any(|i| i.id == "macos_caches:zed"));

        let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
        assert!(clean.errors.is_empty());
        assert_eq!(clean.bytes_reclaimed, 1024 + 2048 + 256);
        assert!(!chrome_cache.exists());
        assert!(!vscode_cache.exists());
        assert!(!brew_log.exists());
        assert!(vscode_ext.exists());
        assert!(safari_db.exists());
        assert!(unlisted_cache.exists());
        assert!(unlisted_log.exists());
        assert!(symlink_keep.exists());
    }

    #[test]
    fn reports_unavailable_on_linux() {
        let linux_ctx =
            ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
        assert!(
            !MacOsAppCachesModule::new()
                .scan(&linux_ctx)
                .unwrap()
                .available
        );
    }
}
