use super::backend::{
    apply_backend_with_rollback, cleanup_alternate_backend_with_rollback, detect_backend,
    disable_backend_with_rollback, inspect_backend, resolve_executable_path, systemd,
};
use super::calc::{compute_next_run, is_due, local_datetime_on};
use super::model::{
    EligibleModuleInfo, ModuleRunSummary, RunOutcome, ScheduleConfig, ScheduleHistoryEntry,
    ScheduleProfile, ScheduleStatus, ScheduleTrigger, ScheduledRunResult, SchedulerBackendKind,
};
use super::store::{
    SchedulePaths, acquire_config_lock, acquire_run_lock, append_history_entry,
    clear_history as clear_history_file, load_config, load_history, read_optional_bytes,
    restore_optional_file, save_config, save_config_checked,
};
use crate::core::Engine;
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandOutput, CommandRunner, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::sys::current_uid;
use crate::core::types::{
    ActionStatus, CleanContext, CleanReport, OptInKind, PrivilegedTask, RiskLevel, ScanContext,
    ScanItem, ScanReport,
};
use chrono::{DateTime, Days, Local, Timelike, Utc};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static RUN_ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);
static SCHEDULE_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_schedule_instance_id() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::time::{SystemTime, UNIX_EPOCH};

    let pid = std::process::id();
    let seq = SCHEDULE_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u32(pid);
    h1.write_u64(seq);
    h1.write_u128(nanos);
    let hi = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u128(nanos);
    h2.write_u64(seq);
    h2.write_u32(pid);
    let lo = h2.finish();

    format!("{hi:016x}{lo:016x}-{seq}")
}

fn build_systemd_fallback_registration(
    runtime: &ScheduleRuntime,
    existing: Option<&ScheduleConfig>,
) -> Option<systemd::SystemdFallbackRegistration> {
    let prev = existing?;
    if !prev.enabled || runtime.paths.systemd_user_dir.is_none() {
        return None;
    }
    let exe = resolve_executable_path(&runtime.host_paths, runtime.executable_override.as_deref())
        .ok()?;
    let service_body = systemd::render_service_unit(&exe, &runtime.paths)
        .ok()?
        .into_bytes();
    let timer_body = systemd::render_timer_unit(prev).into_bytes();
    Some(systemd::SystemdFallbackRegistration {
        service_body,
        timer_body,
        was_enabled: true,
    })
}

/// Injectable host environment for all schedule inspection, mutation, and execution operations.
#[derive(Debug, Clone)]
pub struct ScheduleRuntime {
    pub capabilities: HostCapabilities,
    pub host_paths: HostPaths,
    pub paths: SchedulePaths,
    pub executable_override: Option<PathBuf>,
    pub systemd_runtime_available: bool,
    pub uid: u32,
    pub now_override: Option<DateTime<Local>>,
}

impl ScheduleRuntime {
    /// Builds a [`ScheduleRuntime`] targeting the live host environment.
    pub fn from_host(capabilities: HostCapabilities) -> Result<Self> {
        let host_paths = HostPaths::from_host(capabilities.platform)?;
        Self::from_host_paths(capabilities, host_paths)
    }

    /// Builds a [`ScheduleRuntime`] from pre-resolved [`HostCapabilities`] and [`HostPaths`].
    pub fn from_host_paths(capabilities: HostCapabilities, host_paths: HostPaths) -> Result<Self> {
        let paths = SchedulePaths::resolve(capabilities.platform, &host_paths)?;
        let systemd_runtime_available = capabilities.platform == HostPlatform::Linux
            && Path::new("/run/systemd/system").is_dir();
        Ok(Self {
            capabilities,
            host_paths,
            paths,
            executable_override: None,
            systemd_runtime_available,
            uid: current_uid(),
            now_override: None,
        })
    }

    /// Builds a hermetic [`ScheduleRuntime`] for deterministic tests.
    pub fn for_test(
        capabilities: HostCapabilities,
        host_paths: HostPaths,
        executable: PathBuf,
    ) -> Result<Self> {
        let paths = SchedulePaths::resolve(capabilities.platform, &host_paths)?;
        Ok(Self {
            capabilities,
            host_paths,
            paths,
            executable_override: Some(executable),
            systemd_runtime_available: false,
            uid: 1000,
            now_override: None,
        })
    }

    /// Overrides whether `/run/systemd/system` is treated as present.
    pub fn with_systemd_runtime(mut self, available: bool) -> Self {
        self.systemd_runtime_available = available;
        self
    }

    /// Overrides the numeric user ID (used for macOS `launchctl` `gui/<uid>` domains).
    pub fn with_uid(mut self, uid: u32) -> Self {
        self.uid = uid;
        self
    }

    /// Injects a deterministic local wall-clock timestamp.
    pub fn with_now(mut self, now: DateTime<Local>) -> Self {
        self.now_override = Some(now);
        self
    }

    /// Returns the effective current local timestamp.
    pub fn now(&self) -> DateTime<Local> {
        self.now_override.unwrap_or_else(Local::now)
    }

    /// Detects the active OS scheduler backend for this runtime.
    pub fn detect_backend(&self, runner: &dyn CommandRunner) -> SchedulerBackendKind {
        detect_backend(
            self.capabilities.platform,
            runner,
            self.systemd_runtime_available,
        )
    }
}

/// Returns dynamic metadata for all host-active modules eligible for unattended scheduled runs.
pub fn eligible_modules_for(caps: &HostCapabilities) -> Vec<EligibleModuleInfo> {
    let platform = caps.platform;
    Engine::for_capabilities(caps)
        .modules()
        .iter()
        .filter_map(|module| {
            let support = module.unattended_support(platform);
            if !support.any_unprivileged() {
                return None;
            }
            Some(EligibleModuleInfo {
                id: module.id().to_string(),
                name: module.name_for(platform).to_string(),
                short_name: module.short_name_for(platform).to_string(),
                description: module.description_for(platform).to_string(),
                risk_level: module.risk_level(),
                safe_profile_eligible: support.safe_items,
                complete_profile_eligible: support.any_unprivileged(),
                has_partial_root_items: support.has_root_only_items,
            })
        })
        .collect()
}

/// Inspects current schedule config, OS backend status, next run, history, and eligible modules.
///
/// When `schedule.json` does not yet exist, returns a default disabled [`ScheduleConfig`] without
/// creating any files on disk.
pub fn inspect_status(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
) -> Result<ScheduleStatus> {
    let now = runtime.now();
    let config =
        load_config(&runtime.paths.config_file)?.unwrap_or_else(|| ScheduleConfig::default_at(now));
    let backend_kind = runtime.detect_backend(runner);
    build_status(runtime, runner, config, backend_kind)
}

fn ensure_non_root(uid: u32, action: &str) -> Result<()> {
    if uid == 0 {
        return Err(CleanerError::InvalidConfig(format!(
            "cannot {action} a scheduled clean as root (UID 0); scheduled cleans must run as a regular non-root user"
        )));
    }
    Ok(())
}

/// Validates, reconciles, applies to the OS scheduler backend, and persists `config`.
///
/// Acquires the config lock so concurrent schedule mutations serialize cleanly, and applies (or
/// disables) the OS scheduler backend BEFORE writing `schedule.json` so a backend error never
/// leaves persisted config falsely claiming `enabled: true`.
pub fn save_and_apply(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    mut config: ScheduleConfig,
) -> Result<ScheduleStatus> {
    ensure_non_root(runtime.uid, "configure")?;
    config.normalize();
    config.validate()?;

    let _lock = acquire_config_lock(&runtime.paths.config_lock_file())?;
    let existing = load_config(&runtime.paths.config_file)?;
    let now = runtime.now();
    commit_config_under_lock(runtime, runner, config, existing.as_ref(), now)
}

/// Atomically loads the latest config under the config lock, applies `mutate`, validates,
/// reconciles timestamps, updates the OS scheduler backend, and persists the result.
///
/// Serializes against concurrent `save_and_apply`, `update_and_apply`, `disable`, and post-run
/// timestamp updates so partial edits never overwrite a concurrent disable with stale state.
pub fn update_and_apply<F>(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    mutate: F,
) -> Result<ScheduleStatus>
where
    F: FnOnce(&mut ScheduleConfig) -> Result<()>,
{
    ensure_non_root(runtime.uid, "configure")?;
    let _lock = acquire_config_lock(&runtime.paths.config_lock_file())?;
    let existing = load_config(&runtime.paths.config_file)?;
    let now = runtime.now();
    let mut config = existing
        .clone()
        .unwrap_or_else(|| ScheduleConfig::default_at(now));
    mutate(&mut config)?;
    commit_config_under_lock(runtime, runner, config, existing.as_ref(), now)
}

fn commit_config_under_lock(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    mut config: ScheduleConfig,
    existing: Option<&ScheduleConfig>,
    now: DateTime<Local>,
) -> Result<ScheduleStatus> {
    config.normalize();
    config.validate()?;
    let history = load_history(&runtime.paths.history_file)?;

    let reset_timer_state = reconcile_schedule_timestamps(&mut config, existing, now);
    let prev_config_bytes = read_optional_bytes(&runtime.paths.config_file)?;
    let systemd_fallback = build_systemd_fallback_registration(runtime, existing);

    let backend_kind = runtime.detect_backend(runner);
    let primary_rollback = if config.enabled {
        let exe =
            resolve_executable_path(&runtime.host_paths, runtime.executable_override.as_deref())?;
        apply_backend_with_rollback(
            backend_kind,
            &runtime.paths,
            &config,
            &exe,
            runtime.uid,
            reset_timer_state,
            runner,
        )?
    } else {
        disable_backend_with_rollback(
            backend_kind,
            &runtime.paths,
            runtime.uid,
            systemd_fallback.as_ref(),
            runner,
        )?
    };
    let alt_rollback = match cleanup_alternate_backend_with_rollback(
        backend_kind,
        &runtime.paths,
        runtime.systemd_runtime_available,
        systemd_fallback.as_ref(),
        runner,
    ) {
        Ok(rb) => rb,
        Err(err) => {
            let rollback_errors = primary_rollback.restore(runner).err().unwrap_or_default();
            return Err(err.with_rollback_errors(rollback_errors));
        }
    };
    if let Err(write_err) = save_config_checked(&runtime.paths.config_file, &config) {
        let mut rollback_errors = Vec::new();
        if write_err.replaced_target
            && let Err(rb_err) =
                restore_optional_file(&runtime.paths.config_file, prev_config_bytes.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        if let Err(mut errs) = alt_rollback.restore(runner) {
            rollback_errors.append(&mut errs);
        }
        if let Err(mut errs) = primary_rollback.restore(runner) {
            rollback_errors.append(&mut errs);
        }
        return Err(write_err.error.with_rollback_errors(rollback_errors));
    }

    Ok(build_status_with_history(
        runtime,
        runner,
        config,
        backend_kind,
        history,
    ))
}

/// Disables the active schedule, unregisters it from the OS scheduler, and persists `enabled = false`.
pub fn disable(runtime: &ScheduleRuntime, runner: &dyn CommandRunner) -> Result<ScheduleStatus> {
    ensure_non_root(runtime.uid, "disable")?;
    let _lock = acquire_config_lock(&runtime.paths.config_lock_file())?;
    let now = runtime.now();
    let existing = load_config(&runtime.paths.config_file)?;
    let prev_config_bytes = read_optional_bytes(&runtime.paths.config_file)?;
    let systemd_fallback = build_systemd_fallback_registration(runtime, existing.as_ref());
    let mut config = match existing {
        Some(prev) => prev,
        None => {
            let mut fresh = ScheduleConfig::default_at(now);
            fresh.instance_id = generate_schedule_instance_id();
            fresh
        }
    };
    let history = load_history(&runtime.paths.history_file)?;
    config.enabled = false;
    config.updated_at = now.with_timezone(&Utc);

    let backend_kind = runtime.detect_backend(runner);
    let primary_rollback = disable_backend_with_rollback(
        backend_kind,
        &runtime.paths,
        runtime.uid,
        systemd_fallback.as_ref(),
        runner,
    )?;
    let alt_rollback = match cleanup_alternate_backend_with_rollback(
        backend_kind,
        &runtime.paths,
        runtime.systemd_runtime_available,
        systemd_fallback.as_ref(),
        runner,
    ) {
        Ok(rb) => rb,
        Err(err) => {
            let rollback_errors = primary_rollback.restore(runner).err().unwrap_or_default();
            return Err(err.with_rollback_errors(rollback_errors));
        }
    };
    if let Err(write_err) = save_config_checked(&runtime.paths.config_file, &config) {
        let mut rollback_errors = Vec::new();
        if write_err.replaced_target
            && let Err(rb_err) =
                restore_optional_file(&runtime.paths.config_file, prev_config_bytes.as_deref())
        {
            rollback_errors.push(rb_err);
        }
        if let Err(mut errs) = alt_rollback.restore(runner) {
            rollback_errors.append(&mut errs);
        }
        if let Err(mut errs) = primary_rollback.restore(runner) {
            rollback_errors.append(&mut errs);
        }
        return Err(write_err.error.with_rollback_errors(rollback_errors));
    }
    Ok(build_status_with_history(
        runtime,
        runner,
        config,
        backend_kind,
        history,
    ))
}

/// Clears all persisted run history entries.
pub fn clear_history(runtime: &ScheduleRuntime) -> Result<()> {
    ensure_non_root(runtime.uid, "clear history for")?;
    clear_history_file(&runtime.paths.history_file)
}

/// Executes an unattended scheduled (or manual "Run Now") cleanup respecting profile, exclusions,
/// retention policy, and the strict non-root safety invariant.
pub fn run_scheduled_clean(
    runtime: &ScheduleRuntime,
    runner: Arc<dyn CommandRunner>,
    trigger: ScheduleTrigger,
    dry_run: bool,
) -> Result<ScheduledRunResult> {
    run_scheduled_clean_cancellable(runtime, runner, trigger, dry_run, CancelToken::new())
}

/// Cancellable variant of [`run_scheduled_clean`] for GUI background workers.
pub fn run_scheduled_clean_cancellable(
    runtime: &ScheduleRuntime,
    runner: Arc<dyn CommandRunner>,
    trigger: ScheduleTrigger,
    dry_run: bool,
    cancel: CancelToken,
) -> Result<ScheduledRunResult> {
    ensure_non_root(runtime.uid, "execute")?;
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_run_lock(&runtime.paths.lock_file)?)
    };

    let now = runtime.now();
    let config = match prepare_config_for_run(runtime, trigger, now)? {
        RunGate::Proceed(cfg) => cfg,
        RunGate::Skip(result) => return Ok(result),
    };

    let started_at = now.with_timezone(&Utc);
    let start_instant = Instant::now();
    let (reports, scan_failures) =
        execute_unattended_clean(runtime, runner, &config, started_at, dry_run, cancel)?;
    let finished_at = resolve_finished_at(runtime, started_at);
    let duration_ms = start_instant
        .elapsed()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64;

    let entry = build_history_entry(HistoryBuildInput {
        started_at,
        finished_at,
        duration_ms,
        trigger,
        profile: config.profile,
        dry_run,
        reports: &reports,
        scan_failures,
    });

    if !dry_run {
        let history_res = append_history_entry(&runtime.paths.history_file, entry.clone());
        let timestamp_res = if trigger == ScheduleTrigger::Scheduled {
            persist_post_run_timestamps(runtime, &config, now, started_at, finished_at)
        } else {
            Ok(())
        };
        history_res?;
        timestamp_res?;
    }

    Ok(ScheduledRunResult::Executed {
        entry,
        dry_run,
        reports,
    })
}

enum RunGate {
    Proceed(ScheduleConfig),
    Skip(ScheduledRunResult),
}

fn prepare_config_for_run(
    runtime: &ScheduleRuntime,
    trigger: ScheduleTrigger,
    now: DateTime<Local>,
) -> Result<RunGate> {
    let stored = load_config(&runtime.paths.config_file)?;
    match trigger {
        ScheduleTrigger::Scheduled => {
            let Some(config) = stored else {
                return Ok(RunGate::Skip(ScheduledRunResult::SkippedNotEnabled));
            };
            if !config.enabled {
                return Ok(RunGate::Skip(ScheduledRunResult::SkippedNotEnabled));
            }
            if !is_due(&config, now) {
                return Ok(RunGate::Skip(ScheduledRunResult::SkippedNotDue {
                    next_run_at: compute_next_run(&config, now),
                }));
            }
            Ok(RunGate::Proceed(config))
        }
        ScheduleTrigger::Manual => Ok(RunGate::Proceed(
            stored.unwrap_or_else(|| ScheduleConfig::default_at(now)),
        )),
    }
}

/// Defense-in-depth `CommandRunner` wrapper that unconditionally refuses privileged execution
/// during unattended scheduled runs.
pub(crate) struct UnprivilegedOnlyRunner(pub(crate) Arc<dyn CommandRunner>);

impl CommandRunner for UnprivilegedOnlyRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.0.run(program, args)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.0.run_allow_nonzero(program, args)
    }

    fn run_privileged_tasks(
        &self,
        _tasks: &[PrivilegedTask],
    ) -> Result<Vec<PrivilegedTaskOutcome>> {
        Err(CleanerError::PrivilegeEscalationFailed {
            backend: "unattended-scheduled-clean".to_string(),
            reason: "Scheduled clean refuses privileged execution in background mode".to_string(),
            hint: None,
        })
    }

    fn command_exists(&self, program: &str) -> bool {
        self.0.command_exists(program)
    }

    fn privilege_backend_label(&self) -> &'static str {
        self.0.privilege_backend_label()
    }
}

fn execute_unattended_clean(
    runtime: &ScheduleRuntime,
    runner: Arc<dyn CommandRunner>,
    config: &ScheduleConfig,
    started_at: DateTime<Utc>,
    dry_run: bool,
    cancel: CancelToken,
) -> Result<(Vec<CleanReport>, Vec<ScanFailure>)> {
    let engine = Engine::for_capabilities(&runtime.capabilities);
    let filter_ids = active_module_ids_for_run(&engine, runtime.capabilities.platform, config);
    if filter_ids.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let safe_runner: Arc<dyn CommandRunner> = Arc::new(UnprivilegedOnlyRunner(runner));
    let mut scan_ctx = ScanContext::with_capabilities(
        runtime.capabilities.platform,
        safe_runner,
        runtime.host_paths.clone(),
        runtime.capabilities.clone(),
    )
    .with_cancel(cancel);
    scan_ctx.policy.retention = config.retention;
    scan_ctx.now = started_at;

    let scans = engine.scan_all(&scan_ctx, Some(&filter_ids))?;
    let scan_failures = collect_scan_failures(&scans);
    let selected_ids = select_unattended_item_ids(&scans, config);
    if selected_ids.is_empty() {
        return Ok((Vec::new(), scan_failures));
    }

    let clean_ctx = CleanContext::new(scan_ctx)
        .with_cached_scans(scans)
        .with_explicit_ids(selected_ids);
    let reports = engine.clean_all(&clean_ctx, Some(&filter_ids), dry_run)?;
    Ok((reports, scan_failures))
}

fn active_module_ids_for_run(
    engine: &Engine,
    platform: HostPlatform,
    config: &ScheduleConfig,
) -> Vec<String> {
    let excluded: HashSet<&str> = config.excluded_modules.iter().map(String::as_str).collect();
    engine
        .modules()
        .iter()
        .filter(|module| {
            if excluded.contains(module.id()) {
                return false;
            }
            let support = module.unattended_support(platform);
            match config.profile {
                ScheduleProfile::Safe => support.safe_items,
                ScheduleProfile::Complete => support.any_unprivileged(),
            }
        })
        .map(|module| module.id().to_string())
        .collect()
}

fn select_unattended_item_ids(scans: &[ScanReport], config: &ScheduleConfig) -> HashSet<String> {
    let opt_ins: HashSet<OptInKind> = config.opt_ins.iter().copied().collect();
    let mut selected = HashSet::new();
    for report in scans {
        if !report.available {
            continue;
        }
        for item in &report.items {
            if is_item_eligible_unattended(item, config.profile, &opt_ins) {
                selected.insert(item.id.clone());
            }
        }
    }
    selected
}

/// Hard safety predicate enforced on every scanned item before unattended execution.
pub(crate) fn is_item_eligible_unattended(
    item: &ScanItem,
    profile: ScheduleProfile,
    opt_ins: &HashSet<OptInKind>,
) -> bool {
    if item.requires_root {
        return false;
    }
    let opt_in_enabled = item.opt_in.is_some_and(|kind| opt_ins.contains(&kind));
    let allowed_by_selection = item.selected_by_default || opt_in_enabled;
    match profile {
        ScheduleProfile::Safe => item.risk_level == RiskLevel::Safe && allowed_by_selection,
        ScheduleProfile::Complete => allowed_by_selection,
    }
}

pub(crate) struct ScanFailure {
    pub(crate) module_id: String,
    pub(crate) module_name: String,
    pub(crate) reason: String,
}

fn collect_scan_failures(scans: &[ScanReport]) -> Vec<ScanFailure> {
    scans
        .iter()
        .filter_map(|report| {
            let reason = report.unavailable_reason.as_deref()?;
            reason.starts_with("Scan failed:").then(|| ScanFailure {
                module_id: report.module_id.clone(),
                module_name: report.module_name.clone(),
                reason: reason.to_string(),
            })
        })
        .collect()
}

pub(crate) struct HistoryBuildInput<'a> {
    pub(crate) started_at: DateTime<Utc>,
    pub(crate) finished_at: DateTime<Utc>,
    pub(crate) duration_ms: u64,
    pub(crate) trigger: ScheduleTrigger,
    pub(crate) profile: ScheduleProfile,
    pub(crate) dry_run: bool,
    pub(crate) reports: &'a [CleanReport],
    pub(crate) scan_failures: Vec<ScanFailure>,
}

#[derive(Default)]
struct RunTotals {
    modules: Vec<ModuleRunSummary>,
    top_errors: Vec<String>,
    failed_module_ids: HashSet<String>,
    total_bytes_reclaimed: u64,
    total_items_cleaned: usize,
    total_items_failed: usize,
    modules_cleaned: usize,
    modules_failed: usize,
}

pub(crate) fn build_history_entry(input: HistoryBuildInput<'_>) -> ScheduleHistoryEntry {
    let mut totals = RunTotals::default();
    record_clean_reports(input.reports, &mut totals);
    record_scan_failures(input.scan_failures, &mut totals);

    let outcome = classify_outcome(
        totals.total_items_cleaned,
        totals.total_items_failed,
        &totals.top_errors,
    );
    let summary = format_run_summary(
        outcome,
        input.dry_run,
        totals.total_items_cleaned,
        totals.modules_cleaned,
        totals.modules_failed,
        totals.top_errors.len(),
    );

    let seq = RUN_ENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
    ScheduleHistoryEntry {
        id: format!("{}-{seq}", input.started_at.timestamp_millis()),
        started_at: input.started_at,
        finished_at: input.finished_at,
        duration_ms: input.duration_ms,
        trigger: input.trigger,
        profile: input.profile,
        outcome,
        total_bytes_reclaimed: totals.total_bytes_reclaimed,
        modules_cleaned: totals.modules_cleaned,
        modules_failed: totals.modules_failed,
        summary,
        modules: totals.modules,
        errors: totals.top_errors,
    }
}

fn record_clean_reports(reports: &[CleanReport], totals: &mut RunTotals) {
    for report in reports {
        let Some(summary) = summarize_clean_report(report) else {
            continue;
        };
        totals.total_bytes_reclaimed = totals
            .total_bytes_reclaimed
            .saturating_add(summary.bytes_reclaimed);
        totals.total_items_cleaned += summary.items_cleaned;
        totals.total_items_failed += summary.items_failed;
        if summary.items_cleaned > 0 {
            totals.modules_cleaned += 1;
        }
        if summary.items_failed > 0 || !summary.errors.is_empty() {
            if totals.failed_module_ids.insert(summary.module_id.clone()) {
                totals.modules_failed += 1;
            }
            for err in &summary.errors {
                totals
                    .top_errors
                    .push(format!("{}: {err}", summary.module_id));
            }
        }
        totals.modules.push(summary);
    }
}

fn record_scan_failures(scan_failures: Vec<ScanFailure>, totals: &mut RunTotals) {
    for failure in scan_failures {
        totals
            .top_errors
            .push(format!("{}: {}", failure.module_id, failure.reason));
        if totals.failed_module_ids.insert(failure.module_id.clone()) {
            totals.modules_failed += 1;
        }
        if let Some(existing) = totals
            .modules
            .iter_mut()
            .find(|m| m.module_id == failure.module_id)
        {
            if !existing.errors.iter().any(|e| e == &failure.reason) {
                existing.errors.push(failure.reason);
            }
        } else {
            totals.modules.push(ModuleRunSummary {
                module_id: failure.module_id,
                module_name: failure.module_name,
                bytes_reclaimed: 0,
                items_cleaned: 0,
                items_failed: 0,
                errors: vec![failure.reason],
            });
        }
    }
}

fn summarize_clean_report(report: &CleanReport) -> Option<ModuleRunSummary> {
    let mut items_cleaned = 0usize;
    let mut items_failed = 0usize;
    let mut errors = report.errors.clone();

    for action in &report.actions {
        match &action.status {
            ActionStatus::Cleaned | ActionStatus::DryRun => items_cleaned += 1,
            ActionStatus::Failed(msg) => {
                items_failed += 1;
                if !errors.iter().any(|existing| existing == msg) {
                    errors.push(msg.clone());
                }
            }
            ActionStatus::Skipped => {}
        }
    }

    if items_cleaned == 0 && items_failed == 0 && errors.is_empty() {
        return None;
    }

    Some(ModuleRunSummary {
        module_id: report.module_id.clone(),
        module_name: report.module_name.clone(),
        bytes_reclaimed: report.bytes_reclaimed,
        items_cleaned,
        items_failed,
        errors,
    })
}

fn classify_outcome(
    total_items_cleaned: usize,
    total_items_failed: usize,
    errors: &[String],
) -> RunOutcome {
    if total_items_failed == 0 && errors.is_empty() {
        RunOutcome::Success
    } else if total_items_cleaned > 0 {
        RunOutcome::Partial
    } else {
        RunOutcome::Failed
    }
}

fn format_run_summary(
    outcome: RunOutcome,
    dry_run: bool,
    total_items_cleaned: usize,
    modules_cleaned: usize,
    modules_failed: usize,
    error_count: usize,
) -> String {
    match outcome {
        RunOutcome::Success if total_items_cleaned == 0 => {
            "Already clean — nothing to remove".to_string()
        }
        RunOutcome::Success if dry_run => format!(
            "Dry run: would clean {modules_cleaned} {}",
            plural(modules_cleaned, "module", "modules")
        ),
        RunOutcome::Success => format!(
            "Cleaned {modules_cleaned} {}",
            plural(modules_cleaned, "module", "modules")
        ),
        RunOutcome::Partial => format!("{modules_cleaned} cleaned, {modules_failed} failed"),
        RunOutcome::Failed => {
            let count = error_count.max(modules_failed).max(1);
            format!("Failed ({count} {})", plural(count, "error", "errors"))
        }
    }
}

fn plural<'a>(count: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if count == 1 { singular } else { plural }
}

fn cadence_changed(a: &ScheduleConfig, b: &ScheduleConfig) -> bool {
    a.frequency != b.frequency
        || a.time != b.time
        || a.weekday != b.weekday
        || a.day_of_month != b.day_of_month
}

fn initial_anchor_date(config: &ScheduleConfig, now: DateTime<Local>) -> chrono::NaiveDate {
    let today = now.date_naive();
    if let Some(step) = config.frequency.interval_days() {
        if local_datetime_on(&now.timezone(), today, config.time) > now {
            today
        } else {
            today + Days::new(u64::from(step))
        }
    } else {
        today
    }
}

fn reconcile_schedule_timestamps(
    config: &mut ScheduleConfig,
    existing: Option<&ScheduleConfig>,
    now: DateTime<Local>,
) -> bool {
    let reset_cadence = match existing {
        None => true,
        Some(prev) => (!prev.enabled && config.enabled) || cadence_changed(prev, config),
    };
    if reset_cadence {
        config.instance_id = existing
            .map(|prev| prev.instance_id.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .unwrap_or_else(generate_schedule_instance_id);
        config.cadence_generation = existing
            .map(|prev| prev.cadence_generation.wrapping_add(1))
            .unwrap_or(1);
        config.last_scheduled_run_at = None;
        config.anchor_date = initial_anchor_date(config, now);
    } else if let Some(prev) = existing {
        config.instance_id = prev.instance_id.clone();
        config.cadence_generation = prev.cadence_generation;
        config.anchor_date = prev.anchor_date;
        config.last_scheduled_run_at = prev.last_scheduled_run_at;
    }
    config.updated_at = now.with_timezone(&Utc);
    reset_cadence
}

fn persist_post_run_timestamps(
    runtime: &ScheduleRuntime,
    snapshot: &ScheduleConfig,
    started_local: DateTime<Local>,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Result<()> {
    let _lock = acquire_config_lock(&runtime.paths.config_lock_file())?;
    let Some(mut latest) = load_config(&runtime.paths.config_file)? else {
        return Ok(());
    };
    if cadence_changed(snapshot, &latest)
        || snapshot.instance_id != latest.instance_id
        || snapshot.cadence_generation != latest.cadence_generation
        || snapshot.anchor_date != latest.anchor_date
        || snapshot.last_scheduled_run_at != latest.last_scheduled_run_at
    {
        return Ok(());
    }
    let (run_anchor_time, run_anchor_date) =
        resolve_scheduled_run_anchor(snapshot, started_local, started_at);
    latest.last_scheduled_run_at = Some(run_anchor_time);
    latest.anchor_date = run_anchor_date;
    latest.updated_at = finished_at;
    save_config(&runtime.paths.config_file, &latest)
}

fn resolve_scheduled_run_anchor(
    config: &ScheduleConfig,
    started_local: DateTime<Local>,
    started_at: DateTime<Utc>,
) -> (DateTime<Utc>, chrono::NaiveDate) {
    let local_date = started_local.date_naive();
    if config.time.hour == 23
        && started_local.hour() == 0
        && started_local.minute() < 15
        && let Some(prev_day) = local_date.pred_opt()
    {
        let anchor_local = local_datetime_on(&started_local.timezone(), prev_day, config.time);
        return (anchor_local.with_timezone(&Utc), prev_day);
    }
    (started_at, local_date)
}

fn resolve_finished_at(runtime: &ScheduleRuntime, started_at: DateTime<Utc>) -> DateTime<Utc> {
    if runtime.now_override.is_some() {
        started_at
    } else {
        Local::now().with_timezone(&Utc)
    }
}

fn build_status(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    config: ScheduleConfig,
    backend_kind: SchedulerBackendKind,
) -> Result<ScheduleStatus> {
    let history = load_history(&runtime.paths.history_file)?;
    Ok(build_status_with_history(
        runtime,
        runner,
        config,
        backend_kind,
        history,
    ))
}

fn build_status_with_history(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    config: ScheduleConfig,
    backend_kind: SchedulerBackendKind,
    history: Vec<ScheduleHistoryEntry>,
) -> ScheduleStatus {
    let backend = inspect_backend(backend_kind, &runtime.paths, runtime.uid, runner);
    let next_run_at = compute_next_run(&config, runtime.now());
    let eligible_modules = eligible_modules_for(&runtime.capabilities);
    ScheduleStatus {
        config,
        backend,
        next_run_at,
        history,
        eligible_modules,
    }
}
