use crate::core::command::{CommandSpec, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use crate::core::platform::HostCapabilities;
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{
    CleanContext, CleanReport, CleanerModule, ModuleCategory, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlatpakScope {
    User,
    System,
}

impl FlatpakScope {
    fn flag(self) -> &'static str {
        match self {
            Self::User => "--user",
            Self::System => "--system",
        }
    }

    fn item_id(self) -> &'static str {
        match self {
            Self::User => "flatpak:user:unused",
            Self::System => "flatpak:system:unused",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }

    fn requires_root(self) -> bool {
        matches!(self, Self::System)
    }
}

/// Cleaner module for unused Flatpak runtimes (`flatpak`).
#[derive(Debug, Default)]
pub struct FlatpakModule;

impl FlatpakModule {
    pub fn new() -> Self {
        Self
    }

    /// Parses `flatpak uninstall [--user|--system] --unused` table output into `(app_id, branch)` pairs.
    ///
    /// Ignores informational pinned-runtime notices and returns empty when nothing unused is listed.
    pub fn parse_flatpak_unused_output(output: &str) -> Vec<(String, String)> {
        if output.contains("Nothing unused to uninstall") {
            return Vec::new();
        }

        let mut refs = Vec::new();
        for raw_line in output.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((num_prefix, rest)) = trimmed.split_once('.') else {
                continue;
            };
            if num_prefix.is_empty() || !num_prefix.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }

            let mut tokens = rest.split_whitespace();
            let Some(mut first) = tokens.next() else {
                continue;
            };
            if first.starts_with('[') && first.ends_with(']') {
                let Some(next) = tokens.next() else {
                    continue;
                };
                first = next;
            }

            // Full ref triple (`runtime/org.foo.Platform/x86_64/23.08`) vs table columns (`org.foo.Platform 23.08 r`)
            if let Some(id_and_rest) = first.strip_prefix("runtime/") {
                let parts: Vec<&str> = id_and_rest.split('/').collect();
                if let (Some(app_id), Some(branch)) = (parts.first(), parts.last())
                    && !app_id.is_empty()
                {
                    refs.push(((*app_id).to_string(), (*branch).to_string()));
                    continue;
                }
            }

            let branch = tokens.next().unwrap_or_default().to_string();
            refs.push((first.to_string(), branch));
        }

        refs
    }

    /// Parses `flatpak list --runtime --columns=application,branch,size` output into `(app_id, branch) -> bytes`.
    pub fn parse_flatpak_runtime_sizes(output: &str) -> HashMap<(String, String), u64> {
        let mut sizes = HashMap::new();
        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }

            let (app_id, branch, size_str) = if line.contains('\t') {
                let cols: Vec<&str> = line.split('\t').collect();
                if cols.len() < 3 {
                    continue;
                }
                (cols[0].trim(), cols[1].trim(), cols[2].trim())
            } else {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 3 {
                    continue;
                }
                // `size` may be `"642.5 MB"` (two tokens) or `"642.5MB"` (one token)
                let joined_size = parts[2..].join(" ");
                let app = parts[0].to_string();
                let br = parts[1].to_string();
                if let Some(bytes) = parse_human_size(&joined_size) {
                    sizes.insert((app, br), bytes);
                }
                continue;
            };

            if app_id.eq_ignore_ascii_case("application") && size_str.eq_ignore_ascii_case("size") {
                continue;
            }

            if let Some(bytes) = parse_human_size(size_str) {
                sizes.insert((app_id.to_string(), branch.to_string()), bytes);
            }
        }
        sizes
    }

    fn format_sample_list(refs: &[(String, String)]) -> String {
        const MAX_SHOWN: usize = 4;
        let shown: Vec<String> = refs
            .iter()
            .take(MAX_SHOWN)
            .map(|(id, branch)| {
                if branch.is_empty() {
                    id.clone()
                } else {
                    format!("{id}/{branch}")
                }
            })
            .collect();
        if refs.len() > MAX_SHOWN {
            format!("{} (+{} more)", shown.join(", "), refs.len() - MAX_SHOWN)
        } else {
            shown.join(", ")
        }
    }

    fn scan_scope(
        ctx: &ScanContext,
        scope: FlatpakScope,
        items: &mut Vec<ScanItem>,
        warnings: &mut Vec<String>,
    ) -> Result<()> {
        ctx.check_cancelled()?;
        let out = match ctx
            .runner
            .run_allow_nonzero("flatpak", &["uninstall", scope.flag(), "--unused"])
        {
            Ok(out) => out,
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "Failed to inspect unused Flatpak ({}) runtimes: {err}",
                    scope.label()
                ));
                return Ok(());
            }
        };

        let combined = format!("{}\n{}", out.stdout, out.stderr);
        let unused_refs = Self::parse_flatpak_unused_output(&combined);
        if unused_refs.is_empty() {
            if !out.success()
                && !combined.contains("Nothing unused to uninstall")
                && !combined.contains("Proceed with")
                && !combined.contains("[y/n]")
                && !combined.contains("[Y/n]")
                && !combined.trim().is_empty()
            {
                let snippet = combined.lines().next().unwrap_or("").trim();
                warnings.push(format!(
                    "Flatpak ({}) check returned status {}: {}",
                    scope.label(),
                    out.status_code,
                    snippet
                ));
            }
            return Ok(());
        }

        let size_map = match ctx.runner.run_allow_nonzero(
            "flatpak",
            &[
                "list",
                scope.flag(),
                "--runtime",
                "--columns=application,branch,size",
            ],
        ) {
            Ok(list_out) if list_out.success() => {
                Self::parse_flatpak_runtime_sizes(&list_out.stdout)
            }
            Ok(list_out) => {
                let err_msg = list_out.stderr.trim();
                if !err_msg.is_empty() {
                    warnings.push(format!(
                        "Could not estimate Flatpak ({}) runtime sizes: {err_msg}",
                        scope.label()
                    ));
                }
                HashMap::new()
            }
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(err) => {
                warnings.push(format!(
                    "Could not estimate Flatpak ({}) runtime sizes: {err}",
                    scope.label()
                ));
                HashMap::new()
            }
        };

        let mut total_bytes = 0u64;
        for (app_id, branch) in &unused_refs {
            if let Some(&b) = size_map.get(&(app_id.clone(), branch.clone())) {
                total_bytes = total_bytes.saturating_add(b);
            } else if let Some((_, &b)) = size_map
                .iter()
                .filter(|((id, _), _)| id == app_id)
                .min_by_key(|((_, br), _)| br.as_str())
            {
                total_bytes = total_bytes.saturating_add(b);
            }
        }

        items.push(ScanItem {
            id: scope.item_id().to_string(),
            title: format!(
                "Unused Flatpak {} runtimes ({})",
                scope.label(),
                unused_refs.len()
            ),
            description: Self::format_sample_list(&unused_refs),
            path: None,
            size_bytes: total_bytes,
            size_estimated: true,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: scope.requires_root(),
        });
        Ok(())
    }
}

impl CleanerModule for FlatpakModule {
    fn id(&self) -> &'static str {
        "flatpak"
    }

    fn name(&self) -> &'static str {
        "Flatpak Unused Runtimes"
    }

    fn short_name(&self) -> &'static str {
        "Flatpak"
    }

    fn description(&self) -> &'static str {
        "Detects and uninstalls unused Flatpak user and system runtimes"
    }

    fn category(&self) -> ModuleCategory {
        ModuleCategory::PackageManager
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Safe
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn is_relevant(&self, caps: &HostCapabilities) -> bool {
        caps.platform == HostPlatform::Linux && caps.has_flatpak
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        if ctx.platform != HostPlatform::Linux {
            return Ok(ScanReport::unavailable(
                self,
                "Flatpak is only supported on Linux",
                Vec::new(),
            ));
        }
        if !ctx.runner.command_exists("flatpak") {
            return Ok(ScanReport::unavailable(
                self,
                "Flatpak CLI (`flatpak`) is not installed",
                Vec::new(),
            ));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();
        Self::scan_scope(ctx, FlatpakScope::User, &mut items, &mut warnings)?;
        Self::scan_scope(ctx, FlatpakScope::System, &mut items, &mut warnings)?;

        Ok(ScanReport::for_module(self, true, None, items, warnings))
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut session = ModuleCleanSession::new(self, ctx, dry_run);

        if !scan_report.available {
            return Ok(session.finish());
        }

        for item in &scan_report.items {
            ctx.scan.check_cancelled()?;
            if !ctx.is_selected(item) {
                continue;
            }
            let scope = match item.id.as_str() {
                "flatpak:user:unused" => FlatpakScope::User,
                "flatpak:system:unused" => FlatpakScope::System,
                _ => continue,
            };

            let args = [
                "uninstall",
                scope.flag(),
                "--unused",
                "-y",
                "--noninteractive",
            ];
            let spec = CommandSpec::new("flatpak", args, scope.requires_root());
            let cmd_display = spec.display_command();

            if !scope.requires_root() {
                if dry_run {
                    session.record_dry_run(
                        item.id.clone(),
                        item.title.clone(),
                        item.size_bytes,
                        true,
                        Some(cmd_display.clone()),
                        format!("[dry-run] Would execute: {cmd_display}"),
                    );
                } else {
                    match ctx.scan.runner.run("flatpak", &args) {
                        Ok(out) => {
                            session.record_cleaned(
                                item.id.clone(),
                                item.title.clone(),
                                item.size_bytes,
                                true,
                                Some(cmd_display.clone()),
                                format!("Executed: {cmd_display}"),
                            );
                            if !out.stdout.trim().is_empty() {
                                session.log(out.stdout.trim().to_string());
                            }
                        }
                        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
                        Err(err) => session.record_failed(
                            item.id.clone(),
                            item.title.clone(),
                            true,
                            Some(cmd_display),
                            err.to_string(),
                        ),
                    }
                }
            } else {
                let backend = session.privilege_backend();
                session.submit_privileged(
                    item.id.clone(),
                    item.title.clone(),
                    vec![spec],
                    vec![PendingAction {
                        item_id: item.id.clone(),
                        description: item.title.clone(),
                        bytes_reclaimed: item.size_bytes,
                        bytes_estimated: true,
                    }],
                    Some(format!(
                        "Queued privileged Flatpak system runtime cleanup ({cmd_display}) for single {backend} batch"
                    )),
                );
            }
        }

        Ok(session.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::{CommandOutput, MockCommandRunner};
    use std::path::PathBuf;
    use std::sync::Arc;

    #[test]
    fn parses_unused_output_ignoring_pinned_notices_and_empty_state() {
        assert!(
            FlatpakModule::parse_flatpak_unused_output("Nothing unused to uninstall\n").is_empty()
        );

        let sample = "\
These runtimes in installation 'user' are pinned and won't be removed; see flatpak-pin(1):
  runtime/org.freedesktop.Platform/x86_64/22.08

        ID                                             Branch          Op
 1. [-] org.freedesktop.Platform                       23.08           r
 2.     org.freedesktop.Platform.GL.default            23.08           r

Proceed with these changes to the user installation? [Y/n]: n
";
        let refs = FlatpakModule::parse_flatpak_unused_output(sample);
        assert_eq!(
            refs,
            vec![
                ("org.freedesktop.Platform".to_string(), "23.08".to_string()),
                (
                    "org.freedesktop.Platform.GL.default".to_string(),
                    "23.08".to_string()
                ),
            ]
        );
    }

    #[test]
    fn parses_runtime_sizes_with_tabs_and_nbsp() {
        let out = "org.freedesktop.Platform\t23.08\t642.5\u{a0}MB\norg.kde.Platform\t6.7\t1.1 GB\n";
        let map = FlatpakModule::parse_flatpak_runtime_sizes(out);
        assert_eq!(
            map.get(&("org.freedesktop.Platform".to_string(), "23.08".to_string())),
            Some(&642_500_000)
        );
        assert_eq!(
            map.get(&("org.kde.Platform".to_string(), "6.7".to_string())),
            Some(&1_100_000_000)
        );
    }

    #[test]
    fn scans_dry_runs_and_cleans_user_and_system_flatpaks_safely() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(
            MockCommandRunner::new()
                .with_available("flatpak")
                .on_command_status(
                    "flatpak",
                    &["uninstall", "--user", "--unused"],
                    CommandOutput {
                        status_code: 1,
                        stdout: " 1. org.freedesktop.Platform 23.08 r\nProceed? [Y/n]: n\n"
                            .to_string(),
                        stderr: String::new(),
                    },
                )
                .on_command(
                    "flatpak",
                    &[
                        "list",
                        "--user",
                        "--runtime",
                        "--columns=application,branch,size",
                    ],
                    Ok(CommandOutput::ok(
                        "org.freedesktop.Platform\t23.08\t500 MB\n",
                    )),
                )
                .on_command_status(
                    "flatpak",
                    &["uninstall", "--system", "--unused"],
                    CommandOutput {
                        status_code: 1,
                        stdout: " 1. org.gnome.Platform 46 r\nProceed? [Y/n]: n\n".to_string(),
                        stderr: String::new(),
                    },
                )
                .on_command(
                    "flatpak",
                    &[
                        "list",
                        "--system",
                        "--runtime",
                        "--columns=application,branch,size",
                    ],
                    Ok(CommandOutput::ok("org.gnome.Platform\t46\t800 MB\n")),
                ),
        );

        let ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
        let module = FlatpakModule::new();
        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert!(scan.requires_root);
        assert_eq!(scan.items.len(), 2);
        assert_eq!(scan.items[0].id, "flatpak:user:unused");
        assert!(!scan.items[0].requires_root);
        assert_eq!(scan.items[0].size_bytes, 500_000_000);
        assert_eq!(scan.items[1].id, "flatpak:system:unused");
        assert!(scan.items[1].requires_root);
        assert_eq!(scan.items[1].size_bytes, 800_000_000);

        // Dry-run never invokes `-y` or privileged batch
        let clean_ctx = CleanContext::new(ctx);
        let dry = module.clean(&clean_ctx, true).expect("dry-run");
        assert!(dry.errors.is_empty());
        assert_eq!(dry.bytes_reclaimed, 1_300_000_000);
        assert!(runner.recorded_privileged_batches().is_empty());
        assert!(
            !runner
                .recorded_commands()
                .iter()
                .any(|(_, args)| args.iter().any(|a| a == "-y"))
        );

        // Live clean: user runs unprivileged, system batches privileged
        let live = module.clean(&clean_ctx, false).expect("live clean");
        assert!(live.errors.is_empty());
        assert!(runner.recorded_commands().iter().any(|(p, a)| {
            p == "flatpak" && a == &["uninstall", "--user", "--unused", "-y", "--noninteractive"]
        }));
        let batches = runner.recorded_privileged_batches();
        assert_eq!(batches.len(), 1);
        assert_eq!(
            batches[0][0].args,
            vec![
                "uninstall",
                "--system",
                "--unused",
                "-y",
                "--noninteractive"
            ]
        );
    }

    #[test]
    fn reports_unavailable_when_flatpak_missing_or_macos() {
        let runner = Arc::new(MockCommandRunner::new());
        let linux_ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
        let rep_linux = FlatpakModule::new().scan(&linux_ctx).expect("scan");
        assert!(!rep_linux.available);

        let mac_ctx = ScanContext::for_macos_home(
            Arc::new(MockCommandRunner::new().with_available("flatpak")),
            PathBuf::from("/tmp"),
        );
        let rep_mac = FlatpakModule::new().scan(&mac_ctx).expect("scan");
        assert!(!rep_mac.available);
    }
}
