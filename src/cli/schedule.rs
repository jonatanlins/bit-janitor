use super::args::ElevatorArg;
use super::commands::CliRuntime;
use super::output;
use crate::core::Engine;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostCapabilities;
use crate::core::schedule::{
    self, RunOutcome, ScheduleConfig, ScheduleFrequency, ScheduleProfile, ScheduleStatus,
    ScheduleTrigger, ScheduledRunResult, TimeOfDay, Weekday,
};
use crate::core::types::{OptInKind, ScanPolicy};
use chrono::{DateTime, Local};
use clap::{Args, Subcommand, ValueEnum};
use std::collections::HashSet;
use std::io::Write;

/// Arguments for `bit-janitor schedule`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleArgs {
    #[command(subcommand)]
    pub command: ScheduleCommand,
}

/// Subcommands under `bit-janitor schedule`.
#[derive(Debug, Subcommand, Clone)]
pub enum ScheduleCommand {
    /// Inspect current schedule configuration, OS scheduler status, next run, and recent history.
    Status(ScheduleStatusArgs),
    /// Create or update scheduled clean settings and apply them to the OS scheduler.
    Set(ScheduleSetArgs),
    /// Disable the active schedule and remove its OS scheduler registration.
    Disable(ScheduleDisableArgs),
    /// View or clear recorded scheduled clean run history.
    History(ScheduleHistoryArgs),
    /// Execute a scheduled clean run (also invoked by systemd, cron, and launchd).
    Run(ScheduleRunArgs),
}

/// CLI cadence values for `schedule set --frequency`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FrequencyArg {
    /// Run once every day.
    Daily,
    /// Run once every 2 days.
    #[value(name = "every-2-days", alias = "every_2_days", alias = "2d")]
    Every2Days,
    /// Run once every 3 days.
    #[value(name = "every-3-days", alias = "every_3_days", alias = "3d")]
    Every3Days,
    /// Run once every week on `--weekday`.
    Weekly,
    /// Run once every month on `--day-of-month`.
    Monthly,
}

impl From<FrequencyArg> for ScheduleFrequency {
    fn from(value: FrequencyArg) -> Self {
        match value {
            FrequencyArg::Daily => Self::Daily,
            FrequencyArg::Every2Days => Self::Every2Days,
            FrequencyArg::Every3Days => Self::Every3Days,
            FrequencyArg::Weekly => Self::Weekly,
            FrequencyArg::Monthly => Self::Monthly,
        }
    }
}

/// CLI weekday values for `schedule set --weekday`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WeekdayArg {
    #[value(alias = "monday")]
    Mon,
    #[value(alias = "tuesday")]
    Tue,
    #[value(alias = "wednesday")]
    Wed,
    #[value(alias = "thursday")]
    Thu,
    #[value(alias = "friday")]
    Fri,
    #[value(alias = "saturday")]
    Sat,
    #[value(alias = "sunday")]
    Sun,
}

impl From<WeekdayArg> for Weekday {
    fn from(value: WeekdayArg) -> Self {
        match value {
            WeekdayArg::Mon => Self::Mon,
            WeekdayArg::Tue => Self::Tue,
            WeekdayArg::Wed => Self::Wed,
            WeekdayArg::Thu => Self::Thu,
            WeekdayArg::Fri => Self::Fri,
            WeekdayArg::Sat => Self::Sat,
            WeekdayArg::Sun => Self::Sun,
        }
    }
}

/// CLI profile values for `schedule set --profile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProfileArg {
    /// Clean only Safe-risk unprivileged caches, temp files, and Nix GC.
    Safe,
    /// Clean all unprivileged Safe and Moderate default items (including Trash, containers, HM generations).
    Complete,
}

impl From<ProfileArg> for ScheduleProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Safe => Self::Safe,
            ProfileArg::Complete => Self::Complete,
        }
    }
}

fn parse_time_arg(raw: &str) -> std::result::Result<TimeOfDay, String> {
    TimeOfDay::parse_hh_mm(raw).map_err(|err| err.to_string())
}

/// Arguments for `bit-janitor schedule status`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleStatusArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `bit-janitor schedule set`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleSetArgs {
    /// Enable (`true`) or pause (`false`) the scheduled clean.
    #[arg(long)]
    pub enabled: Option<bool>,

    /// Recurrence cadence (`daily`, `every-2-days`, `every-3-days`, `weekly`, `monthly`).
    #[arg(long, value_enum)]
    pub frequency: Option<FrequencyArg>,

    /// Local wall-clock time in 24-hour `HH:MM` format (e.g., `03:00`).
    #[arg(long, value_name = "HH:MM", value_parser = parse_time_arg)]
    pub time: Option<TimeOfDay>,

    /// Day of the week for `weekly` schedules (`mon`..`sun`).
    #[arg(long, value_enum)]
    pub weekday: Option<WeekdayArg>,

    /// Day of the month for `monthly` schedules (`1..=28`).
    #[arg(long, value_parser = clap::value_parser!(u8).range(1..=28))]
    pub day_of_month: Option<u8>,

    /// Cleanup risk scope (`safe` or `complete`).
    #[arg(long, value_enum)]
    pub profile: Option<ProfileArg>,

    /// Keep at least the newest N generations/snapshots (used in `complete` profile).
    #[arg(long)]
    pub keep: Option<usize>,

    /// Only prune generations/snapshots older than N days.
    #[arg(long, conflicts_with = "no_days")]
    pub days: Option<u64>,

    /// Clear the minimum-age (`--days`) retention filter.
    #[arg(long, conflicts_with = "days")]
    pub no_days: bool,

    /// Exclude a cleaner module ID from scheduled runs (repeatable).
    #[arg(long = "exclude-module", value_name = "ID")]
    pub exclude_modules: Vec<String>,

    /// Re-include a previously excluded cleaner module ID (repeatable).
    #[arg(long = "include-module", value_name = "ID")]
    pub include_modules: Vec<String>,

    /// Opt in to running `nix store optimise` during scheduled runs.
    #[arg(long, conflicts_with = "no_optimise_store")]
    pub optimise_store: bool,

    /// Disable `nix store optimise` during scheduled runs.
    #[arg(long, conflicts_with = "optimise_store")]
    pub no_optimise_store: bool,

    /// Opt in to pruning unused Docker/Podman volumes during Complete scheduled runs.
    #[arg(long, conflicts_with = "no_include_volumes")]
    pub include_volumes: bool,

    /// Disable Docker/Podman volume pruning during scheduled runs.
    #[arg(long, conflicts_with = "include_volumes")]
    pub no_include_volumes: bool,

    /// Opt in to clearing Xcode Archives (.xcarchive) during Complete macOS scheduled runs.
    #[arg(long, conflicts_with = "no_include_xcode_archives")]
    pub include_xcode_archives: bool,

    /// Disable Xcode Archives cleanup during scheduled runs.
    #[arg(long, conflicts_with = "include_xcode_archives")]
    pub no_include_xcode_archives: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `bit-janitor schedule disable`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleDisableArgs {
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `bit-janitor schedule history`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleHistoryArgs {
    /// Maximum number of history entries to show (default: 20; `0` shows all).
    #[arg(long, default_value_t = 20)]
    pub limit: usize,

    /// Clear all recorded scheduled clean run history entries.
    #[arg(long)]
    pub clear: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `bit-janitor schedule run`.
#[derive(Debug, Args, Clone)]
pub struct ScheduleRunArgs {
    /// Invoked by an OS scheduler trigger (checks enabled flag, due cadence, and dedup window).
    #[arg(long)]
    pub scheduled: bool,

    /// Preview actions without deleting files or recording run history.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

pub(super) fn run_schedule<W, F>(args: ScheduleArgs, build_runtime: F, stdout: &mut W) -> Result<()>
where
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    // Scheduled commands are always strictly non-interactive.
    let runtime = build_runtime(ElevatorArg::Auto, true, ScanPolicy::default())?;
    match args.command {
        ScheduleCommand::Status(cmd) => run_status(cmd, &runtime, stdout),
        ScheduleCommand::Set(cmd) => run_set(cmd, &runtime, stdout),
        ScheduleCommand::Disable(cmd) => run_disable(cmd, &runtime, stdout),
        ScheduleCommand::History(cmd) => run_history(cmd, &runtime, stdout),
        ScheduleCommand::Run(cmd) => run_execute(cmd, &runtime, stdout),
    }
}

fn run_status<W: Write>(
    args: ScheduleStatusArgs,
    runtime: &CliRuntime,
    stdout: &mut W,
) -> Result<()> {
    let sched_rt = runtime.resolve_schedule_runtime()?;
    let status = schedule::inspect_status(&sched_rt, runtime.scan_ctx.runner.as_ref())?;
    write_status_output(stdout, &status, sched_rt.now(), args.json)
}

fn run_set<W: Write>(args: ScheduleSetArgs, runtime: &CliRuntime, stdout: &mut W) -> Result<()> {
    let sched_rt = runtime.resolve_schedule_runtime()?;
    let now = sched_rt.now();
    let mut config = schedule::load_config(&sched_rt.paths.config_file)?
        .unwrap_or_else(|| ScheduleConfig::default_at(now));

    apply_set_args(&mut config, &args, &sched_rt.capabilities)?;
    let status = schedule::save_and_apply(&sched_rt, runtime.scan_ctx.runner.as_ref(), config)?;
    write_status_output(stdout, &status, now, args.json)
}

fn run_disable<W: Write>(
    args: ScheduleDisableArgs,
    runtime: &CliRuntime,
    stdout: &mut W,
) -> Result<()> {
    let sched_rt = runtime.resolve_schedule_runtime()?;
    let status = schedule::disable(&sched_rt, runtime.scan_ctx.runner.as_ref())?;
    write_status_output(stdout, &status, sched_rt.now(), args.json)
}

fn run_history<W: Write>(
    args: ScheduleHistoryArgs,
    runtime: &CliRuntime,
    stdout: &mut W,
) -> Result<()> {
    let sched_rt = runtime.resolve_schedule_runtime()?;
    if args.clear {
        schedule::clear_history(&sched_rt)?;
        if args.json {
            let rendered = output::render_schedule_history_cleared_json()
                .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
            writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
        } else {
            writeln!(stdout, "Cleared scheduled clean run history.")
                .map_err(|e| CleanerError::io("stdout", e))?;
        }
        return Ok(());
    }

    let all_entries = schedule::load_history(&sched_rt.paths.history_file)?;
    let total = all_entries.len();
    let shown = if args.limit == 0 || args.limit >= total {
        all_entries.as_slice()
    } else {
        &all_entries[..args.limit]
    };

    if args.json {
        let rendered = output::render_schedule_history_json(total, shown)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_schedule_history_human(stdout, shown, total, sched_rt.now())
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn run_execute<W: Write>(
    args: ScheduleRunArgs,
    runtime: &CliRuntime,
    stdout: &mut W,
) -> Result<()> {
    let sched_rt = runtime.resolve_schedule_runtime()?;
    let trigger = if args.scheduled {
        ScheduleTrigger::Scheduled
    } else {
        ScheduleTrigger::Manual
    };
    let result = schedule::run_scheduled_clean(
        &sched_rt,
        runtime.scan_ctx.runner.clone(),
        trigger,
        args.dry_run,
    )?;

    if args.json {
        let rendered = output::render_schedule_run_json(&result)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_schedule_run_human(stdout, &result, sched_rt.now())
            .map_err(|e| CleanerError::io("stdout", e))?;
    }

    if matches!(
        &result,
        ScheduledRunResult::Executed { entry, .. }
            if matches!(entry.outcome, RunOutcome::Failed | RunOutcome::Partial)
    ) {
        return Err(CleanerError::CleanFailed);
    }
    Ok(())
}

fn write_status_output<W: Write>(
    stdout: &mut W,
    status: &ScheduleStatus,
    now: DateTime<Local>,
    json: bool,
) -> Result<()> {
    if json {
        let rendered = output::render_schedule_status_json(status)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_schedule_status_human(stdout, status, now)
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn apply_set_args(
    config: &mut ScheduleConfig,
    args: &ScheduleSetArgs,
    caps: &HostCapabilities,
) -> Result<()> {
    apply_cadence_and_retention(config, args);
    apply_module_exclusions(config, &args.exclude_modules, &args.include_modules, caps)?;
    apply_opt_in_toggle(
        &mut config.opt_ins,
        OptInKind::NixStoreOptimise,
        args.optimise_store,
        args.no_optimise_store,
    );
    apply_opt_in_toggle(
        &mut config.opt_ins,
        OptInKind::ContainerVolumes,
        args.include_volumes,
        args.no_include_volumes,
    );
    apply_opt_in_toggle(
        &mut config.opt_ins,
        OptInKind::XcodeArchives,
        args.include_xcode_archives,
        args.no_include_xcode_archives,
    );
    Ok(())
}

fn apply_cadence_and_retention(config: &mut ScheduleConfig, args: &ScheduleSetArgs) {
    if let Some(enabled) = args.enabled {
        config.enabled = enabled;
    }
    if let Some(freq) = args.frequency {
        config.frequency = freq.into();
    }
    if let Some(time) = args.time {
        config.time = time;
    }
    if let Some(weekday) = args.weekday {
        config.weekday = weekday.into();
    }
    if let Some(day) = args.day_of_month {
        config.day_of_month = day;
    }
    if let Some(profile) = args.profile {
        config.profile = profile.into();
    }
    if let Some(keep) = args.keep {
        config.retention.keep_generations = Some(keep);
    }
    if let Some(days) = args.days {
        config.retention.older_than_days = Some(days);
    } else if args.no_days {
        config.retention.older_than_days = None;
    }
}

fn apply_module_exclusions(
    config: &mut ScheduleConfig,
    exclude_modules: &[String],
    include_modules: &[String],
    caps: &HostCapabilities,
) -> Result<()> {
    if exclude_modules.is_empty() && include_modules.is_empty() {
        return Ok(());
    }

    let engine = Engine::for_capabilities(caps);
    engine.validate_module_filter(Some(exclude_modules))?;
    engine.validate_module_filter(Some(include_modules))?;
    validate_unattended_module_ids(&engine, caps.platform, exclude_modules)?;
    validate_unattended_module_ids(&engine, caps.platform, include_modules)?;

    let include_set: HashSet<&str> = include_modules.iter().map(String::as_str).collect();
    if let Some(conflict) = exclude_modules
        .iter()
        .find(|id| include_set.contains(id.as_str()))
    {
        return Err(CleanerError::InvalidConfig(format!(
            "module `{conflict}` cannot be passed to both `--exclude-module` and `--include-module`"
        )));
    }

    config
        .excluded_modules
        .extend(exclude_modules.iter().cloned());
    config
        .excluded_modules
        .retain(|id| !include_set.contains(id.as_str()));
    Ok(())
}

fn validate_unattended_module_ids(
    engine: &Engine,
    platform: HostPlatform,
    ids: &[String],
) -> Result<()> {
    for id in ids {
        if let Some(module) = engine.modules().iter().find(|m| m.id() == id.as_str())
            && !module.unattended_support(platform).any_unprivileged()
        {
            return Err(CleanerError::InvalidConfig(format!(
                "module `{id}` requires root privileges and is already skipped by unattended scheduled cleans"
            )));
        }
    }
    Ok(())
}

fn apply_opt_in_toggle(opt_ins: &mut Vec<OptInKind>, kind: OptInKind, enable: bool, disable: bool) {
    if enable && !opt_ins.contains(&kind) {
        opt_ins.push(kind);
    } else if disable {
        opt_ins.retain(|&existing| existing != kind);
    }
}
