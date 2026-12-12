pub mod output;

use crate::core::Engine;
use crate::core::command::{CommandRunner, PrivilegeEscalator, SystemCommandRunner};
use crate::core::error::{CleanerError, Result};
use crate::core::format::format_bytes;
use crate::core::platform::HostCapabilities;
use crate::core::sys::primary_disk_usage;
use crate::core::types::{CleanContext, RetentionPolicy, ScanContext};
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
    /// Automatically pick `root`, `pkexec` (Linux desktop), or `sudo` (macOS / headless / missing `pkexec`).
    #[default]
    Auto,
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

fn build_scan_context(
    runner: Arc<dyn CommandRunner>,
    keep: usize,
    days: Option<u64>,
    depth: usize,
    journal_size: String,
    tmp_days: u64,
) -> Result<ScanContext> {
    let mut ctx = ScanContext::from_host(runner)?;
    ctx.retention = RetentionPolicy {
        keep_generations: Some(keep),
        older_than_days: days,
    };
    ctx.gc_root_max_depth = depth;
    ctx.journal_vacuum_size = journal_size;
    ctx.tmp_min_age_days = tmp_days;
    Ok(ctx)
}

fn confirm_prompt(total_bytes: u64, privilege_backend: Option<&str>) -> Result<bool> {
    let mut stdout = io::stdout();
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
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CleanerError::io("stdin", e))?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(matches!(trimmed.as_str(), "y" | "yes"))
}

/// Executes a parsed CLI command against the real host system.
pub fn run(command: Commands) -> Result<()> {
    match command {
        Commands::Modules(args) => {
            let runner = SystemCommandRunner::new();
            let caps = HostCapabilities::from_host_env(&runner);
            let active_ids: HashSet<String> = Engine::for_capabilities(&caps)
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
                let json = output::render_modules_json(&caps, &descriptors)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                println!("{json}");
            } else {
                let mut stdout = io::stdout().lock();
                output::write_modules_human(&mut stdout, &caps, &descriptors, args.all)
                    .map_err(|e| CleanerError::io("stdout", e))?;
            }
            Ok(())
        }
        Commands::Scan(args) => {
            let runner = Arc::new(SystemCommandRunner::new());
            let ctx = build_scan_context(
                runner,
                args.keep,
                args.days,
                args.depth,
                args.journal_size,
                args.tmp_days,
            )?;
            let engine = if args.all_modules {
                Engine::all_modules()
            } else {
                Engine::for_capabilities(&ctx.capabilities)
            };
            let filter = (!args.modules.is_empty()).then_some(args.modules.as_slice());
            engine.validate_module_filter(filter)?;

            let du = primary_disk_usage().ok();
            let reports = engine.scan_all(&ctx, filter)?;

            if args.json {
                let json = output::render_scan_json(du, &reports)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                println!("{json}");
            } else {
                let mut stdout = io::stdout().lock();
                output::write_scan_human(&mut stdout, du, &reports)
                    .map_err(|e| CleanerError::io("stdout", e))?;
            }
            Ok(())
        }
        Commands::Clean(args) => {
            let runner = Arc::new(SystemCommandRunner::with_escalator(
                args.elevator.into(),
                args.json,
            ));
            let scan_ctx = build_scan_context(
                runner.clone(),
                args.keep,
                args.days,
                args.depth,
                args.journal_size,
                args.tmp_days,
            )?;
            let engine = Engine::for_capabilities(&scan_ctx.capabilities);
            let filter = (!args.modules.is_empty()).then_some(args.modules.as_slice());
            engine.validate_module_filter(filter)?;

            let mut clean_ctx = CleanContext::new(scan_ctx.clone());
            clean_ctx.include_volumes = args.include_volumes;
            clean_ctx.optimise_store = args.optimise_store;
            clean_ctx.include_autoremove = args.include_autoremove;
            clean_ctx.include_orphans = args.include_orphans;
            clean_ctx.include_xcode_archives = args.include_xcode_archives;
            clean_ctx.include_apfs_snapshots = args.include_apfs_snapshots;
            clean_ctx.include_ostree_rollback = args.include_ostree_rollback;

            if !args.dry_run && !args.yes && !args.json {
                let preview = engine.scan_all(&scan_ctx, filter)?;
                let mut est_total = 0u64;
                let mut needs_root = false;
                for report in &preview {
                    for item in &report.items {
                        if clean_ctx.is_selected(item) {
                            est_total = est_total.saturating_add(item.size_bytes);
                            if item.requires_root {
                                needs_root = true;
                            }
                        }
                    }
                }
                let privilege_backend = needs_root.then(|| runner.privilege_backend_label());
                if !confirm_prompt(est_total, privilege_backend)? {
                    println!("Aborted.");
                    return Ok(());
                }
            }

            let reports = engine.clean_all(&clean_ctx, filter, args.dry_run)?;

            if args.json {
                let json = output::render_clean_json(args.dry_run, &reports)
                    .map_err(|e| CleanerError::ParseError(e.to_string()))?;
                println!("{json}");
            } else {
                let mut stdout = io::stdout().lock();
                output::write_clean_human(&mut stdout, args.dry_run, &reports)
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
}
