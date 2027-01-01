use crate::core::Engine;
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, PrivilegeEscalator, SystemCommandRunner};
use crate::core::disk_breakdown::{self, DiskBreakdown, JunkTotals};
use crate::core::error::CleanerError;
use crate::core::platform::{HostCapabilities, HostPaths};
use crate::core::schedule::{
    ScheduleRuntime, ScheduleStatus, ScheduleTrigger, ScheduledRunResult, clear_history,
    inspect_status, run_scheduled_clean, update_and_apply,
};
use crate::core::selection::CleanTier;
use crate::core::sys::{primary_disk_usage, primary_volume_info};
use crate::core::types::{
    CleanContext, CleanReport, ItemSelection, RetentionPolicy, ScanContext, ScanReport,
};
use crate::gui::schedule_state::{ScheduleBackendMode, ScheduleEdit};
use crate::gui::state::{App, Message, ScanOutcome, ScanTaskResult, ScheduleMessage};
use iced::Task;
use std::any::Any;
use std::sync::Arc;

struct ScanJob {
    engine: Arc<Engine>,
    capabilities: HostCapabilities,
    retention: RetentionPolicy,
    cancel: CancelToken,
}

struct CleanJob {
    engine: Arc<Engine>,
    capabilities: HostCapabilities,
    retention: RetentionPolicy,
    selection: ItemSelection,
    selected_modules: Vec<String>,
    cached_scans: Vec<ScanReport>,
}

pub(super) fn format_panic_payload(label: &str, payload: Box<dyn Any + Send>) -> String {
    let detail = payload
        .downcast_ref::<&str>()
        .copied()
        .map(str::to_string)
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "unknown panic payload".to_string());
    format!("{label} panicked: {detail}")
}

pub(super) fn spawn_worker<T, W, E, M>(
    thread_name: &'static str,
    label: &'static str,
    work: W,
    on_error: E,
    into_message: M,
) -> Task<Message>
where
    T: Send + 'static,
    W: FnOnce() -> T + Send + 'static,
    E: Fn(String) -> T + Send + Copy + 'static,
    M: FnOnce(T) -> Message + Send + 'static,
{
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    let spawn_res = std::thread::Builder::new()
        .name(thread_name.to_string())
        .spawn(move || {
            let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
                Ok(res) => res,
                Err(payload) => on_error(format_panic_payload(label, payload)),
            };
            let _ = tx.send(outcome);
        });

    if let Err(err) = spawn_res {
        return Task::done(into_message(on_error(format!(
            "Failed to spawn {label} thread: {err}"
        ))));
    }

    Task::perform(
        async move {
            rx.await
                .unwrap_or_else(|_| on_error(format!("{label} thread exited unexpectedly")))
        },
        into_message,
    )
}

fn execute_scan_job(job: ScanJob) -> ScanTaskResult {
    let runner = Arc::new(SystemCommandRunner::new().with_cancel(job.cancel.clone()));
    let mut ctx = match ScanContext::from_host_with_capabilities(runner, job.capabilities) {
        Ok(ctx) => ctx.with_cancel(job.cancel.clone()),
        Err(CleanerError::Cancelled) => return ScanTaskResult::Cancelled,
        Err(e) => return ScanTaskResult::Failed(e.to_string()),
    };
    ctx.policy.retention = job.retention;
    let du = primary_disk_usage().ok();
    let vol = primary_volume_info();
    match job.engine.scan_all(&ctx, None) {
        Ok(_) if job.cancel.is_cancelled() => ScanTaskResult::Cancelled,
        Ok(reports) => ScanTaskResult::Completed(ScanOutcome {
            disk_usage: du,
            volume_info: vol,
            reports,
        }),
        Err(CleanerError::Cancelled) => ScanTaskResult::Cancelled,
        Err(e) => ScanTaskResult::Failed(e.to_string()),
    }
}

fn execute_measure_disk(
    capabilities: HostCapabilities,
    junk_reports: Vec<ScanReport>,
    cancel: CancelToken,
) -> Result<DiskBreakdown, String> {
    let runner = SystemCommandRunner::new().with_cancel(cancel.clone());
    let paths = HostPaths::from_host(capabilities.platform).map_err(|e| e.to_string())?;
    let junk = JunkTotals::from_reports(&junk_reports, &paths.home_dir);
    disk_breakdown::measure(&runner, &capabilities, &paths, junk, &cancel)
        .map_err(|e| e.to_string())
}

fn execute_clean_job(job: CleanJob) -> Result<Vec<CleanReport>, String> {
    let runner = Arc::new(SystemCommandRunner::new());
    let mut scan_ctx = ScanContext::from_host_with_capabilities(runner, job.capabilities)
        .map_err(|e| e.to_string())?;
    scan_ctx.policy.retention = job.retention;
    let clean_ctx = CleanContext::new(scan_ctx)
        .with_selection(job.selection)
        .with_cached_scans(job.cached_scans);
    let filter = (!job.selected_modules.is_empty()).then_some(job.selected_modules.as_slice());
    job.engine
        .clean_all(&clean_ctx, filter, false)
        .map_err(|e| e.to_string())
}

fn schedule_runner() -> Arc<SystemCommandRunner> {
    Arc::new(SystemCommandRunner::with_escalator(
        PrivilegeEscalator::Auto,
        true,
    ))
}

fn execute_load_schedule(capabilities: HostCapabilities) -> Result<ScheduleStatus, String> {
    let runtime = ScheduleRuntime::from_host(capabilities).map_err(|e| e.to_string())?;
    let runner = schedule_runner();
    inspect_status(&runtime, runner.as_ref()).map_err(|e| e.to_string())
}

pub(crate) fn apply_schedule_edits(
    runtime: &ScheduleRuntime,
    runner: &dyn CommandRunner,
    edits: &[ScheduleEdit],
) -> crate::core::error::Result<ScheduleStatus> {
    update_and_apply(runtime, runner, |config| {
        for edit in edits {
            let _ = edit.apply(config);
        }
        Ok(())
    })
}

fn execute_save_schedule(
    capabilities: HostCapabilities,
    edits: Vec<ScheduleEdit>,
) -> Result<ScheduleStatus, String> {
    let runtime = ScheduleRuntime::from_host(capabilities).map_err(|e| e.to_string())?;
    let runner = schedule_runner();
    apply_schedule_edits(&runtime, runner.as_ref(), &edits).map_err(|e| e.to_string())
}

fn execute_run_scheduled_clean(
    capabilities: HostCapabilities,
) -> Result<ScheduledRunResult, String> {
    let runtime = ScheduleRuntime::from_host(capabilities).map_err(|e| e.to_string())?;
    let runner = schedule_runner();
    run_scheduled_clean(&runtime, runner, ScheduleTrigger::Manual, false).map_err(|e| e.to_string())
}

fn execute_clear_schedule_history(capabilities: HostCapabilities) -> Result<(), String> {
    let runtime = ScheduleRuntime::from_host(capabilities).map_err(|e| e.to_string())?;
    clear_history(&runtime).map_err(|e| e.to_string())
}

impl App {
    pub(super) fn spawn_scan_task(&mut self, cancel: CancelToken) -> Task<Message> {
        self.scan_id = self.scan_id.wrapping_add(1);
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let scan_id = self.scan_id;
        let job = ScanJob {
            engine: Arc::clone(&self.engine),
            capabilities: self.capabilities.clone(),
            retention: RetentionPolicy {
                keep_generations: Some(self.keep_generations),
                older_than_days: self.older_than_days,
            },
            cancel,
        };

        spawn_worker(
            "bit-janitor-scan",
            "Scan task",
            move || execute_scan_job(job),
            ScanTaskResult::Failed,
            move |res| Message::ScanFinished(scan_id, res),
        )
    }

    pub(super) fn spawn_measure_disk_task(&self, cancel: CancelToken) -> Task<Message> {
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let run_id = self.disk_measurement.run_id;
        let capabilities = self.capabilities.clone();
        let junk_reports = self.selection.get(CleanTier::Basic).reports().to_vec();
        spawn_worker(
            "bit-janitor-disk",
            "Disk measurement",
            move || execute_measure_disk(capabilities, junk_reports, cancel),
            Err,
            move |result| Message::DiskMeasured(run_id, result),
        )
    }

    pub(super) fn spawn_clean_task(&self, tier: CleanTier) -> Task<Message> {
        let selection = self.selection.get(tier);
        let selected_modules: Vec<String> = selection
            .selected_module_summaries()
            .into_iter()
            .map(|m| m.module_id)
            .collect();
        let job = CleanJob {
            engine: Arc::clone(&self.engine),
            capabilities: self.capabilities.clone(),
            retention: RetentionPolicy {
                keep_generations: Some(self.keep_generations),
                older_than_days: self.older_than_days,
            },
            selection: selection.to_item_selection(),
            selected_modules,
            cached_scans: selection.reports().to_vec(),
        };

        spawn_worker(
            "bit-janitor-clean",
            "Clean task",
            move || execute_clean_job(job),
            Err,
            Message::CleanFinished,
        )
    }

    pub(super) fn spawn_load_schedule_task(&self) -> Task<Message> {
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let capabilities = self.capabilities.clone();
        spawn_worker(
            "bit-janitor-schedule-load",
            "Schedule load task",
            move || execute_load_schedule(capabilities),
            Err,
            |res| Message::Schedule(ScheduleMessage::Loaded(res)),
        )
    }

    pub(super) fn spawn_save_schedule_task(
        &self,
        edits: Vec<ScheduleEdit>,
        revision: u64,
    ) -> Task<Message> {
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let capabilities = self.capabilities.clone();
        spawn_worker(
            "bit-janitor-schedule-save",
            "Schedule save task",
            move || execute_save_schedule(capabilities, edits),
            Err,
            move |result| Message::Schedule(ScheduleMessage::Saved { revision, result }),
        )
    }

    pub(super) fn spawn_run_scheduled_clean_task(&self) -> Task<Message> {
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let capabilities = self.capabilities.clone();
        spawn_worker(
            "bit-janitor-schedule-run",
            "Scheduled clean task",
            move || execute_run_scheduled_clean(capabilities),
            Err,
            |res| Message::Schedule(ScheduleMessage::RunNowFinished(res)),
        )
    }

    pub(super) fn spawn_clear_schedule_history_task(&self) -> Task<Message> {
        if self.schedule.backend_mode == ScheduleBackendMode::NoOp {
            return Task::none();
        }
        let capabilities = self.capabilities.clone();
        spawn_worker(
            "bit-janitor-schedule-clear-history",
            "Schedule history clear task",
            move || execute_clear_schedule_history(capabilities),
            Err,
            |res| Message::Schedule(ScheduleMessage::HistoryCleared(res)),
        )
    }
}
