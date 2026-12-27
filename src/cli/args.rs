use crate::core::command::PrivilegeEscalator;
use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use crate::core::types::{OptInKind, RetentionPolicy, ScanPolicy};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::collections::HashSet;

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

impl ScanArgs {
    pub(super) fn build_scan_policy(&self) -> Result<ScanPolicy> {
        build_scan_policy(PolicyInputs {
            keep: self.keep,
            days: self.days,
            depth: self.depth,
            journal_size: &self.journal_size,
            tmp_days: self.tmp_days,
        })
    }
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

    pub(super) fn build_scan_policy(&self) -> Result<ScanPolicy> {
        build_scan_policy(PolicyInputs {
            keep: self.keep,
            days: self.days,
            depth: self.depth,
            journal_size: &self.journal_size,
            tmp_days: self.tmp_days,
        })
    }
}

struct PolicyInputs<'a> {
    keep: usize,
    days: Option<u64>,
    depth: usize,
    journal_size: &'a str,
    tmp_days: u64,
}

fn build_scan_policy(inputs: PolicyInputs<'_>) -> Result<ScanPolicy> {
    let trimmed = inputs.journal_size.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
        || parse_human_size(trimmed).is_none_or(|bytes| bytes == 0)
    {
        return Err(CleanerError::InvalidConfig(format!(
            "invalid --journal-size `{}` (expected a positive size like 200M, 512K, or 1G)",
            inputs.journal_size
        )));
    }
    Ok(ScanPolicy {
        retention: RetentionPolicy {
            keep_generations: Some(inputs.keep),
            older_than_days: inputs.days,
        },
        gc_root_max_depth: inputs.depth,
        journal_vacuum_size: trimmed.to_string(),
        tmp_min_age_days: inputs.tmp_days,
    })
}
