pub mod output;

use crate::core::Engine;
use crate::core::command::{PrivilegeEscalator, SystemCommandRunner};
use crate::core::error::{CleanerError, Result};
use crate::core::format::{format_bytes, parse_human_size};
use crate::core::selection::CleanupSelection;
use crate::core::sys::{DiskUsage, primary_disk_usage};
use crate::core::types::{
    CleanContext, ItemSelection, OptInKind, RetentionPolicy, ScanContext, ScanPolicy,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::collections::HashSet;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

/// BitJanitor — Nix-first multi-OS disk-cleaning and maintenance application for NixOS, Fedora, Arch, openSUSE, Linux, and macOS.
#[derive(Debug, Parser)]
#[command(
    name = "bit-janitor",
    version,
    about = "Nix-first multi-OS disk-cleaning and maintenance application for NixOS, Fedora, Arch, openSUSE, Linux, and macOS"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Supported privilege escalation backends for `bit-janitor clean`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ElevatorArg {
    /// Automatically pick `root`, `run0`/setuid `pkexec` (Linux desktop), or `sudo` (macOS / headless / fallback).
    #[default]
    Auto,
    /// Require systemd Polkit elevation (`run0`, Linux only).
    Run0,
    /// Require Polkit (`pkexec`, Linux only).
    Pkexec,
    /// Require macOS administrator authentication (`osascript`, macOS only).
    Osascript,
    /// Require `sudo` (or direct root if already UID 0).
    Sudo,
}

impl From<ElevatorArg> for PrivilegeEscalator {
    fn from(value: ElevatorArg) -> Self {
        match value {
            ElevatorArg::Auto => Self::Auto,
            ElevatorArg::Run0 => Self::Run0,
            ElevatorArg::Pkexec => Self::Pkexec,
            ElevatorArg::Osascript => Self::Osascript,
            ElevatorArg::Sudo => Self::Sudo,
        }
    }
}

/// Supported CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Scan the system and report reclaimable disk space.
    Scan(ScanArgs),
    /// Clean selected categories (supports --dry-run and retention policies).
    Clean(CleanArgs),
    /// List cleaner modules detected for this host (or all built-in modules with --all).
    Modules(ModulesArgs),
}

/// Arguments for `bit-janitor modules`.
#[derive(Debug, Args, Clone)]
pub struct ModulesArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Include all built-in cleaner modules regardless of detected OS/distro.
    #[arg(long)]
    pub all: bool,
}

/// Arguments for `bit-janitor scan`.
#[derive(Debug, Args, Clone)]
pub struct ScanArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Include all built-in cleaner modules regardless of detected OS/distro.
    #[arg(long)]
    pub all_modules: bool,

    /// Keep the newest N generations, snapshots, or cached package versions (default: 5).
    #[arg(long, default_value_t = 5)]
    pub keep: usize,

    /// Only target generations or snapshots older than N days.
    #[arg(long)]
    pub days: Option<u64>,

    /// Restrict operation to specific module ID(s) (repeatable; run `bit-janitor modules` to list IDs).
    #[arg(short = 'm', long = "module")]
    pub modules: Vec<String>,

    /// Maximum directory traversal depth from $HOME when searching for `result*` GC roots.
    #[arg(long, default_value_t = 4)]
    pub depth: usize,

    /// Target systemd journal size when vacuuming (e.g., 200M).
    #[arg(long, default_value = "200M")]
    pub journal_size: String,

    /// Minimum age in days for stale `/tmp`, `/var/tmp`, and macOS `$TMPDIR` items.
    #[arg(long, default_value_t = 7)]
    pub tmp_days: u64,
}

/// Arguments for `bit-janitor clean`.
#[derive(Debug, Args, Clone)]
pub struct CleanArgs {
    /// Preview actions without modifying disk state or escalating privileges.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,

    /// Keep the newest N generations, snapshots, or cached package versions (default: 5).
    #[arg(long, default_value_t = 5)]
    pub keep: usize,

    /// Only target generations or snapshots older than N days.
    #[arg(long)]
    pub days: Option<u64>,

    /// Restrict operation to specific module ID(s) (repeatable; run `bit-janitor modules` to list IDs).
    #[arg(short = 'm', long = "module")]
    pub modules: Vec<String>,

    /// Maximum directory traversal depth from $HOME when searching for `result*` GC roots.
    #[arg(long, default_value_t = 4)]
    pub depth: usize,

    /// Target systemd journal size when vacuuming (e.g., 200M).
    #[arg(long, default_value = "200M")]
    pub journal_size: String,

    /// Minimum age in days for stale `/tmp`, `/var/tmp`, and macOS `$TMPDIR` items.
    #[arg(long, default_value_t = 7)]
    pub tmp_days: u64,

    /// Opt in to pruning unused Docker/Podman volumes (Caution).
    #[arg(long)]
    pub include_volumes: bool,

    /// Opt in to running `nix store optimise` (hard-link deduplication).
    #[arg(long)]
    pub optimise_store: bool,

    /// Opt in to removing unneeded Fedora packages via `dnf autoremove` (Caution).
    #[arg(long)]
    pub include_autoremove: bool,

    /// Opt in to removing Arch Linux orphan packages via `pacman -Rns` (Caution).
    #[arg(long)]
    pub include_orphans: bool,

    /// Opt in to clearing Xcode Archives (.xcarchive) on macOS (Caution).
    #[arg(long)]
    pub include_xcode_archives: bool,

    /// Opt in to purging APFS local Time Machine snapshots on macOS (Moderate).
    #[arg(long)]
    pub include_apfs_snapshots: bool,

    /// Opt in to pruning non-booted/unpinned rpm-ostree rollback deployments (Caution).
    #[arg(long)]
    pub include_ostree_rollback: bool,

    /// Privilege escalation backend for root-required actions.
    #[arg(long, value_enum, default_value_t = ElevatorArg::Auto)]
    pub elevator: ElevatorArg,

    /// Skip interactive confirmation prompt.
    #[arg(short = 'y', long)]
    pub yes: bool,
}

impl CleanArgs {
    /// Collects the typed [`OptInKind`] flags enabled via CLI arguments.
    pub fn opt_ins(&self) -> HashSet<OptInKind> {
        let mut set = HashSet::new();
        if self.include_volumes {
            set.insert(OptInKind::ContainerVolumes);
        }
        if self.optimise_store {
            set.insert(OptInKind::NixStoreOptimise);
        }
        if self.include_autoremove {
            set.insert(OptInKind::DnfAutoremove);
        }
        if self.include_orphans {
            set.insert(OptInKind::PacmanOrphans);
        }
        if self.include_xcode_archives {
            set.insert(OptInKind::XcodeArchives);
        }
        if self.include_apfs_snapshots {
            set.insert(OptInKind::ApfsSnapshots);
        }
        if self.include_ostree_rollback {
            set.insert(OptInKind::OstreeRollback);
        }
        set
    }
}

/// Runtime dependencies injected into [`run_with`] for testability.
pub struct CliRuntime {
    pub disk_usage: Option<DiskUsage>,
    pub scan_ctx: ScanContext,
}

fn build_scan_policy(
    keep: usize,
    days: Option<u64>,
    depth: usize,
    journal_size: String,
    tmp_days: u64,
) -> Result<ScanPolicy> {
    let trimmed = journal_size.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
        || parse_human_size(trimmed).is_none_or(|bytes| bytes == 0)
    {
        return Err(CleanerError::InvalidConfig(format!(
            "invalid --journal-size `{journal_size}` (expected a positive size like 200M, 512K, or 1G)"
        )));
    }
    Ok(ScanPolicy {
        retention: RetentionPolicy {
            keep_generations: Some(keep),
            older_than_days: days,
        },
        gc_root_max_depth: depth,
        journal_vacuum_size: trimmed.to_string(),
        tmp_min_age_days: tmp_days,
    })
}

fn confirm_prompt<R: BufRead, W: Write>(
    stdin: &mut R,
    stdout: &mut W,
    total_bytes: u64,
    privilege_backend: Option<&str>,
) -> Result<bool> {
    let priv_note = match privilege_backend {
        Some("root") => " Privileged steps will run directly as root.".to_string(),
        Some(backend) => format!(" Privileged steps will prompt once via {backend}."),
        None => String::new(),
    };
    writeln!(
        stdout,
        "About to clean selected items (~{} reclaimable).{}",
        format_bytes(total_bytes),
        priv_note
    )
    .map_err(|e| CleanerError::io("stdout", e))?;
    write!(stdout, "Proceed? [y/N]: ").map_err(|e| CleanerError::io("stdout", e))?;
    stdout.flush().map_err(|e| CleanerError::io("stdout", e))?;

    let mut line = String::new();
    stdin
        .read_line(&mut line)
        .map_err(|e| CleanerError::io("stdin", e))?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

/// Executes a parsed CLI command using an injected runtime builder and I/O streams.
pub fn run_with<R, W, F>(
    command: Commands,
    build_runtime: F,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<()>
where
    R: BufRead,
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    match command {
        Commands::Modules(args) => {
            let runtime = build_runtime(ElevatorArg::Auto, args.json, ScanPolicy::default())?;
            let caps = &runtime.scan_ctx.capabilities;
            let active_ids: HashSet<String> = Engine::for_capabilities(caps)
                .modules()
                .iter()
                .map(|m| m.id().to_string())
                .collect();
            let all_engine = Engine::all_modules();
            let descriptors: Vec<output::ModuleDescriptor> = all_engine
                .modules()
                .iter()
                .filter_map(|m| {
                    let active = active_ids.contains(m.id());
                    if !args.all && !active {
                        return None;
                    }
                    Some(output::ModuleDescriptor {
                        id: m.id().to_string(),
                        short_name: m.short_name().to_string(),
                        name: m.name().to_string(),
                        category: m.category(),
                        risk_level: m.risk_level(),
                        requires_root: m.requires_root(),
                        retention_mode: m.retention_mode(),
                        active_on_host: active,
                        description: m.description().to_string(),
                    })
                })
                .collect();

            if args.json {
                let json = output::render_modules_json(caps, &descriptors)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                writeln!(stdout, "{json}").map_err(|e| CleanerError::io("stdout", e))?;
            } else {
                output::write_modules_human(stdout, caps, &descriptors, args.all)
                    .map_err(|e| CleanerError::io("stdout", e))?;
            }
            Ok(())
        }
        Commands::Scan(args) => {
            let policy = build_scan_policy(
                args.keep,
                args.days,
                args.depth,
                args.journal_size,
                args.tmp_days,
            )?;
            let runtime = build_runtime(ElevatorArg::Auto, args.json, policy)?;
            let ctx = runtime.scan_ctx;
            let engine = if args.all_modules {
                Engine::all_modules()
            } else {
                Engine::for_capabilities(&ctx.capabilities)
            };
            let filter = (!args.modules.is_empty()).then_some(args.modules.as_slice());
            engine.validate_module_filter(filter)?;

            let du = runtime.disk_usage;
            let reports = engine.scan_all(&ctx, filter)?;

            if args.json {
                let json = output::render_scan_json(du, &reports)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                writeln!(stdout, "{json}").map_err(|e| CleanerError::io("stdout", e))?;
            } else {
                output::write_scan_human(stdout, du, &reports)
                    .map_err(|e| CleanerError::io("stdout", e))?;
            }
            Ok(())
        }
        Commands::Clean(args) => {
            let opt_ins = args.opt_ins();
            let policy = build_scan_policy(
                args.keep,
                args.days,
                args.depth,
                args.journal_size,
                args.tmp_days,
            )?;
            let runtime = build_runtime(args.elevator, args.json, policy)?;
            let scan_ctx = runtime.scan_ctx;
            let engine = Engine::for_capabilities(&scan_ctx.capabilities);
            let filter = (!args.modules.is_empty()).then_some(args.modules.as_slice());
            engine.validate_module_filter(filter)?;

            let selection = ItemSelection::Default { opt_ins };
            let clean_ctx = CleanContext::new(scan_ctx.clone()).with_selection(selection.clone());

            if !args.dry_run && !args.yes && !args.json {
                let preview = engine.scan_all(&scan_ctx, filter)?;
                let summary =
                    CleanupSelection::from_reports_with_selection(preview, &selection).summary();
                if summary.selected_item_count == 0 {
                    writeln!(stdout, "Nothing to clean.")
                        .map_err(|e| CleanerError::io("stdout", e))?;
                    return Ok(());
                }
                let privilege_backend = summary
                    .requires_root
                    .then(|| scan_ctx.runner.privilege_backend_label());
                if !confirm_prompt(stdin, stdout, summary.selected_bytes, privilege_backend)? {
                    writeln!(stdout, "Aborted.").map_err(|e| CleanerError::io("stdout", e))?;
                    return Ok(());
                }
            }

            let reports = engine.clean_all(&clean_ctx, filter, args.dry_run)?;

            if args.json {
                let json = output::render_clean_json(args.dry_run, &reports)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                writeln!(stdout, "{json}").map_err(|e| CleanerError::io("stdout", e))?;
            } else {
                output::write_clean_human(stdout, args.dry_run, &reports)
                    .map_err(|e| CleanerError::io("stdout", e))?;
            }

            let has_errors = reports.iter().any(|r| !r.errors.is_empty());
            if has_errors {
                return Err(CleanerError::CommandFailed {
                    program: "bit-janitor".to_string(),
                    args: vec!["clean".to_string()],
                    status: Some(1),
                    stderr: "one or more clean actions failed".to_string(),
                });
            }

            Ok(())
        }
    }
}

/// Executes a parsed CLI command against the real host system.
pub fn run(command: Commands) -> Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    run_with(
        command,
        |elevator, json, policy| {
            let runner = Arc::new(SystemCommandRunner::with_escalator(elevator.into(), json));
            let mut scan_ctx = ScanContext::from_host(runner)?;
            scan_ctx.policy = policy;
            Ok(CliRuntime {
                disk_usage: primary_disk_usage().ok(),
                scan_ctx,
            })
        },
        &mut stdin,
        &mut stdout,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_no_subcommand_for_gui_launch() {
        let cli = Cli::try_parse_from(["bit-janitor"]).expect("parse empty");
        assert!(cli.command.is_none());
    }

    #[test]
    fn parses_scan_and_clean_flags() {
        let scan = Cli::try_parse_from([
            "bit-janitor",
            "scan",
            "--json",
            "--keep",
            "3",
            "--days",
            "14",
            "-m",
            "generations",
            "-m",
            "dev_caches",
        ])
        .expect("parse scan");

        match scan.command {
            Some(Commands::Scan(s)) => {
                assert!(s.json);
                assert_eq!(s.keep, 3);
                assert_eq!(s.days, Some(14));
                assert_eq!(s.modules, vec!["generations", "dev_caches"]);
            }
            _ => panic!("expected Scan"),
        }

        let clean = Cli::try_parse_from([
            "bit-janitor",
            "clean",
            "--dry-run",
            "--keep",
            "7",
            "--include-volumes",
            "--optimise-store",
            "--include-autoremove",
            "--include-orphans",
            "--include-xcode-archives",
            "--include-apfs-snapshots",
            "--include-ostree-rollback",
            "-y",
        ])
        .expect("parse clean");

        match clean.command {
            Some(Commands::Clean(c)) => {
                assert!(c.dry_run);
                assert_eq!(c.keep, 7);
                assert!(c.include_volumes);
                assert!(c.optimise_store);
                assert!(c.include_autoremove);
                assert!(c.include_orphans);
                assert!(c.include_xcode_archives);
                assert!(c.include_apfs_snapshots);
                assert!(c.include_ostree_rollback);
                assert_eq!(c.elevator, ElevatorArg::Auto);
                assert!(c.yes);
            }
            _ => panic!("expected Clean"),
        }

        let scan_all = Cli::try_parse_from(["bit-janitor", "scan", "--all-modules"])
            .expect("parse scan --all-modules");
        match scan_all.command {
            Some(Commands::Scan(s)) => assert!(s.all_modules),
            _ => panic!("expected Scan"),
        }

        let mods = Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"])
            .expect("parse modules");
        match mods.command {
            Some(Commands::Modules(m)) => {
                assert!(m.all);
                assert!(m.json);
            }
            _ => panic!("expected Modules"),
        }

        for (flag, expected) in [
            ("auto", ElevatorArg::Auto),
            ("run0", ElevatorArg::Run0),
            ("pkexec", ElevatorArg::Pkexec),
            ("osascript", ElevatorArg::Osascript),
            ("sudo", ElevatorArg::Sudo),
        ] {
            let parsed = Cli::try_parse_from(["bit-janitor", "clean", "--elevator", flag])
                .expect("parse --elevator");
            match parsed.command {
                Some(Commands::Clean(c)) => assert_eq!(c.elevator, expected),
                _ => panic!("expected Clean"),
            }
        }
    }

    fn test_runtime(
        runner: Arc<dyn crate::core::command::CommandRunner>,
        home: std::path::PathBuf,
        caps: crate::core::platform::HostCapabilities,
        policy: ScanPolicy,
    ) -> CliRuntime {
        let mut scan_ctx = ScanContext::for_home(runner, home);
        scan_ctx.capabilities = caps;
        scan_ctx.policy = policy;
        CliRuntime {
            disk_usage: Some(DiskUsage {
                total_bytes: 100_000,
                available_bytes: 40_000,
                used_bytes: 60_000,
            }),
            scan_ctx,
        }
    }

    #[test]
    fn run_with_modules_json_and_human_filter_by_capabilities() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );

        let cmd = match Cli::try_parse_from(["bit-janitor", "modules", "--json"])
            .expect("parse")
            .command
            .unwrap()
        {
            command @ Commands::Modules(_) => command,
            _ => unreachable!(),
        };
        let mut out = Vec::new();
        run_with(
            cmd,
            |_, _, policy| {
                Ok(test_runtime(
                    runner.clone(),
                    dir.path().to_path_buf(),
                    caps.clone(),
                    policy,
                ))
            },
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect("modules --json");

        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
        let mods = parsed["modules"].as_array().expect("modules array");
        assert!(mods.iter().any(|m| m["id"] == "dev_caches"));
        assert!(!mods.iter().any(|m| m["id"] == "generations"));

        let all_cmd = Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"])
            .expect("parse --all")
            .command
            .unwrap();
        let mut out_all = Vec::new();
        run_with(
            all_cmd,
            |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut out_all,
        )
        .expect("modules --all --json");

        let parsed_all: serde_json::Value = serde_json::from_slice(&out_all).expect("valid json");
        assert_eq!(parsed_all["modules"].as_array().unwrap().len(), 16);
    }

    #[test]
    fn run_with_scan_json_outputs_reports_and_reclaimable_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; 2048]).unwrap();

        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );
        let cmd = Cli::try_parse_from(["bit-janitor", "scan", "--json", "-m", "dev_caches"])
            .expect("parse scan")
            .command
            .unwrap();

        let mut out = Vec::new();
        run_with(
            cmd,
            |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect("scan --json");

        let parsed: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
        assert_eq!(parsed["total_reclaimable_bytes"].as_u64(), Some(2048));
        assert_eq!(parsed["reports"][0]["module_id"], "dev_caches");
    }

    #[test]
    fn run_with_clean_dry_run_does_not_delete_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );
        let cmd = Cli::try_parse_from(["bit-janitor", "clean", "--dry-run", "-m", "dev_caches"])
            .expect("parse clean")
            .command
            .unwrap();

        let mut out = Vec::new();
        run_with(
            cmd,
            |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect("clean --dry-run");

        let stdout_text = String::from_utf8(out).expect("utf8");
        assert!(stdout_text.contains("Dry-Run Preview"));
        assert!(cargo_pkg.exists());
    }

    #[test]
    fn run_with_clean_interactive_decline_aborts_without_cleaning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );
        let cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
            .expect("parse clean")
            .command
            .unwrap();

        let mut out = Vec::new();
        let mut input = io::Cursor::new(b"n\n".to_vec());
        run_with(
            cmd,
            |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
            &mut input,
            &mut out,
        )
        .expect("clean decline");

        let stdout_text = String::from_utf8(out).expect("utf8");
        assert!(stdout_text.contains("Proceed? [y/N]:"));
        assert!(stdout_text.contains("Aborted."));
        assert!(cargo_pkg.exists());
    }

    #[test]
    fn run_with_clean_interactive_accept_cleans_and_reports_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cargo_pkg = dir.path().join(".cargo/registry/cache/crate.crate");
        std::fs::create_dir_all(cargo_pkg.parent().unwrap()).unwrap();
        std::fs::write(&cargo_pkg, vec![0u8; 1024]).unwrap();

        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );
        let cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
            .expect("parse clean")
            .command
            .unwrap();

        let mut out = Vec::new();
        let mut input = io::Cursor::new(b"y\n".to_vec());
        run_with(
            cmd,
            |_, _, policy| {
                Ok(test_runtime(
                    runner.clone(),
                    dir.path().to_path_buf(),
                    caps.clone(),
                    policy,
                ))
            },
            &mut input,
            &mut out,
        )
        .expect("clean accept");
        assert!(!cargo_pkg.exists());

        // Verify error propagation returns exit status 1
        let fail_runner = Arc::new(
            crate::core::command::MockCommandRunner::new()
                .with_available("docker")
                .on_command(
                    "docker",
                    &["system", "df", "--format", "{{json .}}"],
                    Ok(crate::core::command::CommandOutput::ok(
                        "{\"Type\":\"Build Cache\",\"Size\":\"10MB\",\"Reclaimable\":\"10MB\"}",
                    )),
                )
                .on_command(
                    "docker",
                    &["builder", "prune", "-af"],
                    Err("docker daemon error".to_string()),
                ),
        );
        let fail_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-y", "-m", "containers"])
            .expect("parse clean fail")
            .command
            .unwrap();
        let mut fail_out = Vec::new();
        let err = run_with(
            fail_cmd,
            |_, _, policy| {
                Ok(test_runtime(
                    fail_runner,
                    dir.path().to_path_buf(),
                    caps,
                    policy,
                ))
            },
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut fail_out,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CleanerError::CommandFailed {
                status: Some(1),
                ..
            }
        ));
    }

    #[test]
    fn rejects_invalid_journal_size_and_skips_prompt_when_nothing_to_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let runner = Arc::new(crate::core::command::MockCommandRunner::new());
        let caps = crate::core::platform::HostCapabilities::linux(
            crate::core::platform::LinuxDistro::Other,
        );

        let bad_cmd = Cli::try_parse_from([
            "bit-janitor",
            "scan",
            "--journal-size",
            "not-a-size",
            "-m",
            "dev_caches",
        ])
        .expect("parse")
        .command
        .unwrap();
        let mut out = Vec::new();
        let err = run_with(
            bad_cmd,
            |_, _, policy| {
                Ok(test_runtime(
                    runner.clone(),
                    dir.path().to_path_buf(),
                    caps.clone(),
                    policy,
                ))
            },
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .unwrap_err();
        assert!(matches!(err, CleanerError::InvalidConfig(_)));

        // Interactive clean on an empty home should print "Nothing to clean." and skip prompt.
        let clean_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"])
            .expect("parse clean")
            .command
            .unwrap();
        let mut clean_out = Vec::new();
        run_with(
            clean_cmd,
            |_, _, policy| Ok(test_runtime(runner, dir.path().to_path_buf(), caps, policy)),
            &mut io::Cursor::new(Vec::<u8>::new()),
            &mut clean_out,
        )
        .expect("empty interactive clean");
        let text = String::from_utf8(clean_out).expect("utf8");
        assert!(text.contains("Nothing to clean."));
        assert!(!text.contains("Proceed?"));
    }
}
