use super::args::{AnalyzeArgs, CleanArgs, Commands, ElevatorArg, ModulesArgs, ScanArgs};
use super::output;
use crate::core::Engine;
use crate::core::analyzer::{AnalysisReport, AnalyzerConfig, SizeMetric};
use crate::core::cancel::CancelToken;
use crate::core::command::SystemCommandRunner;
use crate::core::error::{CleanerError, Result};
use crate::core::format::format_bytes;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::schedule::ScheduleRuntime;
use crate::core::selection::CleanupSelection;
use crate::core::sys::{DiskUsage, primary_disk_usage};
use crate::core::types::{
    CleanContext, CleanReport, ItemSelection, ScanContext, ScanPolicy, ScanReport,
};
use std::ffi::OsStr;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;

/// Runtime dependencies injected into [`run_with`] for testability.
pub struct CliRuntime {
    pub disk_usage: Option<DiskUsage>,
    pub scan_ctx: ScanContext,
    /// Optional [`ScheduleRuntime`] override for deterministic hermetic tests.
    pub schedule_runtime: Option<ScheduleRuntime>,
}

impl CliRuntime {
    /// Attaches an explicit [`ScheduleRuntime`] override (useful for hermetic tests).
    pub fn with_schedule_runtime(mut self, runtime: ScheduleRuntime) -> Self {
        self.schedule_runtime = Some(runtime);
        self
    }

    pub(super) fn resolve_schedule_runtime(&self) -> Result<ScheduleRuntime> {
        match &self.schedule_runtime {
            Some(runtime) => Ok(runtime.clone()),
            None => ScheduleRuntime::from_host_paths(
                self.scan_ctx.capabilities.clone(),
                self.scan_ctx.paths.clone(),
            ),
        }
    }
}

struct InteractivePreview<'a> {
    engine: &'a Engine,
    scan_ctx: &'a ScanContext,
    filter: Option<&'a [String]>,
    selection: &'a ItemSelection,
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

fn collect_module_descriptors(
    caps: &HostCapabilities,
    include_all: bool,
) -> Vec<output::ModuleDescriptor> {
    Engine::all_modules()
        .modules()
        .iter()
        .filter_map(|m| {
            let active = m.is_relevant(caps);
            if !include_all && !active {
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
        .collect()
}

fn run_modules<W, F>(args: ModulesArgs, build_runtime: F, stdout: &mut W) -> Result<()>
where
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    let runtime = build_runtime(ElevatorArg::Auto, args.json, ScanPolicy::default())?;
    let caps = &runtime.scan_ctx.capabilities;
    let descriptors = collect_module_descriptors(caps, args.all);

    if args.json {
        let json = output::render_modules_json(caps, &descriptors)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{json}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_modules_human(stdout, caps, &descriptors, args.all)
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn run_scan<W, F>(args: ScanArgs, build_runtime: F, stdout: &mut W) -> Result<()>
where
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    let policy = args.policy.build_scan_policy()?;
    let runtime = build_runtime(ElevatorArg::Auto, args.json, policy)?;
    let ctx = runtime.scan_ctx;
    let engine = if args.all_modules {
        Engine::all_modules()
    } else {
        Engine::for_capabilities(&ctx.capabilities)
    };
    let filter = (!args.policy.modules.is_empty()).then_some(args.policy.modules.as_slice());
    engine.validate_module_filter(filter)?;

    let du = runtime.disk_usage;
    let reports = engine.scan_all(&ctx, filter)?;

    if args.json {
        let json = output::render_scan_json(du, &reports)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{json}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_scan_human(stdout, du, &reports)
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn confirm_interactive_clean<R: BufRead, W: Write>(
    preview_req: &InteractivePreview<'_>,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<Option<Vec<ScanReport>>> {
    let preview = preview_req
        .engine
        .scan_all(preview_req.scan_ctx, preview_req.filter)?;
    let summary = CleanupSelection::summarize_reports(&preview, preview_req.selection);
    if summary.selected_item_count == 0 {
        writeln!(stdout, "Nothing to clean.").map_err(|e| CleanerError::io("stdout", e))?;
        return Ok(None);
    }
    let privilege_backend = summary
        .requires_root
        .then(|| preview_req.scan_ctx.runner.privilege_backend_label());
    if !confirm_prompt(stdin, stdout, summary.selected_bytes, privilege_backend)? {
        writeln!(stdout, "Aborted.").map_err(|e| CleanerError::io("stdout", e))?;
        return Ok(None);
    }
    Ok(Some(preview))
}

fn write_clean_output<W: Write>(
    stdout: &mut W,
    dry_run: bool,
    json: bool,
    reports: &[CleanReport],
) -> Result<()> {
    if json {
        let rendered = output::render_clean_json(dry_run, reports)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_clean_human(stdout, dry_run, reports)
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn run_clean<R, W, F>(
    args: CleanArgs,
    build_runtime: F,
    stdin: &mut R,
    stdout: &mut W,
) -> Result<()>
where
    R: BufRead,
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    if !args.dry_run && !args.yes && args.json {
        return Err(CleanerError::InvalidConfig(
            "non-interactive `--json` clean requires `--yes` (or `--dry-run`)".to_string(),
        ));
    }

    let opt_ins = args.opt_ins();
    let policy = args.policy.build_scan_policy()?;
    let runtime = build_runtime(args.elevator, args.json, policy)?;
    let scan_ctx = runtime.scan_ctx;
    let engine = Engine::for_capabilities(&scan_ctx.capabilities);
    let filter = (!args.policy.modules.is_empty()).then_some(args.policy.modules.as_slice());
    engine.validate_module_filter(filter)?;

    let selection = ItemSelection::Default { opt_ins };
    let mut clean_ctx = CleanContext::new(scan_ctx.clone()).with_selection(selection.clone());

    if !args.dry_run && !args.yes {
        let preview_req = InteractivePreview {
            engine: &engine,
            scan_ctx: &scan_ctx,
            filter,
            selection: &selection,
        };
        let Some(preview) = confirm_interactive_clean(&preview_req, stdin, stdout)? else {
            return Ok(());
        };
        clean_ctx = clean_ctx.with_cached_scans(preview);
    }

    let reports = engine.clean_all(&clean_ctx, filter, args.dry_run)?;
    write_clean_output(stdout, args.dry_run, args.json, &reports)?;

    if reports.iter().any(|r| !r.errors.is_empty()) {
        return Err(CleanerError::CleanFailed);
    }
    Ok(())
}

fn write_analyze_output<W: Write>(
    stdout: &mut W,
    report: &AnalysisReport,
    opts: &output::AnalyzeRenderOptions,
    json: bool,
) -> Result<()> {
    if json {
        let rendered = output::render_analyze_json(report, opts)
            .map_err(|e| CleanerError::SerializationError(e.to_string()))?;
        writeln!(stdout, "{rendered}").map_err(|e| CleanerError::io("stdout", e))?;
    } else {
        output::write_analyze_human(stdout, report, opts)
            .map_err(|e| CleanerError::io("stdout", e))?;
    }
    Ok(())
}

fn execute_analyze<W: Write>(
    args: &AnalyzeArgs,
    target: PathBuf,
    cancel: &CancelToken,
    stdout: &mut W,
) -> Result<()> {
    let metric = if args.apparent_size {
        SizeMetric::Apparent
    } else {
        SizeMetric::Allocated
    };
    let config = AnalyzerConfig::new(target)
        .with_metric(metric)
        .with_one_file_system(!args.cross_devices)
        .with_include_hidden(!args.exclude_hidden);

    let report = crate::core::analyzer::analyze_path_quiet(&config, cancel)?;
    let render_opts = output::AnalyzeRenderOptions {
        metric,
        top: args.top,
        depth: args.depth,
        min_percent: args.min_percent,
    };
    write_analyze_output(stdout, &report, &render_opts, args.json)
}

fn run_analyze<W, F>(mut args: AnalyzeArgs, build_runtime: F, stdout: &mut W) -> Result<()>
where
    W: Write,
    F: FnOnce(ElevatorArg, bool, ScanPolicy) -> Result<CliRuntime>,
{
    args.validate()?;
    let runtime = build_runtime(ElevatorArg::Auto, args.json, ScanPolicy::default())?;
    let target = args
        .path
        .take()
        .unwrap_or_else(|| runtime.scan_ctx.paths.home_dir.clone());
    execute_analyze(&args, target, &runtime.scan_ctx.cancel, stdout)
}

pub(super) fn resolve_analyze_target(
    path: Option<PathBuf>,
    home_env: Option<&OsStr>,
) -> Result<PathBuf> {
    if let Some(explicit) = path {
        return Ok(explicit);
    }
    HostPaths::resolve_optional_abs_dir(home_env).ok_or_else(|| {
        CleanerError::InvalidConfig(
            "HOME environment variable is not set, is relative, or contains `..`".to_string(),
        )
    })
}

fn run_analyze_host<W: Write>(mut args: AnalyzeArgs, stdout: &mut W) -> Result<()> {
    args.validate()?;
    let target = match args.path.take() {
        Some(explicit) => explicit,
        None => resolve_analyze_target(None, std::env::var_os("HOME").as_deref())?,
    };
    execute_analyze(&args, target, &CancelToken::new(), stdout)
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
        Commands::Modules(args) => run_modules(args, build_runtime, stdout),
        Commands::Scan(args) => run_scan(args, build_runtime, stdout),
        Commands::Clean(args) => run_clean(args, build_runtime, stdin, stdout),
        Commands::Schedule(args) => super::schedule::run_schedule(args, build_runtime, stdout),
        Commands::Analyze(args) => run_analyze(args, build_runtime, stdout),
    }
}

/// Executes a parsed CLI command against the real host system.
pub fn run(command: Commands) -> Result<()> {
    let mut stdout = io::stdout().lock();
    if let Commands::Analyze(args) = command {
        return run_analyze_host(args, &mut stdout);
    }
    let mut stdin = io::stdin().lock();
    let needs_disk_usage = matches!(command, Commands::Scan(_));
    run_with(
        command,
        |elevator, non_interactive, policy| {
            let runner = Arc::new(SystemCommandRunner::with_escalator(
                elevator.into(),
                non_interactive,
            ));
            let mut scan_ctx = ScanContext::from_host(runner)?;
            scan_ctx.policy = policy;
            Ok(CliRuntime {
                disk_usage: needs_disk_usage
                    .then(|| primary_disk_usage().ok())
                    .flatten(),
                scan_ctx,
                schedule_runtime: None,
            })
        },
        &mut stdin,
        &mut stdout,
    )
}
