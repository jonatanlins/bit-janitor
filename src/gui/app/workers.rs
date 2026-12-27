use crate::core::Engine;
use crate::core::cancel::CancelToken;
use crate::core::command::SystemCommandRunner;
use crate::core::error::CleanerError;
use crate::core::sys::{primary_disk_usage, primary_volume_info};
use crate::core::types::{CleanContext, CleanReport, ItemSelection, RetentionPolicy, ScanContext};
use crate::gui::state::{App, Message, ScanOutcome, ScanTaskResult};
use iced::Task;
use std::sync::Arc;

struct ScanJob {
    engine: Arc<Engine>,
    retention: RetentionPolicy,
    cancel: CancelToken,
}

struct CleanJob {
    engine: Arc<Engine>,
    retention: RetentionPolicy,
    selection: ItemSelection,
    selected_modules: Vec<String>,
}

fn execute_scan_job(job: ScanJob) -> ScanTaskResult {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runner = Arc::new(SystemCommandRunner::new().with_cancel(job.cancel.clone()));
        let mut ctx = match ScanContext::from_host(runner) {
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
    }));
    match result {
        Ok(res) => res,
        Err(_) => ScanTaskResult::Failed("Scan task panicked".to_string()),
    }
}

fn execute_clean_job(job: CleanJob) -> Result<Vec<CleanReport>, String> {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let runner = Arc::new(SystemCommandRunner::new());
        let mut scan_ctx = ScanContext::from_host(runner).map_err(|e| e.to_string())?;
        scan_ctx.policy.retention = job.retention;
        let clean_ctx = CleanContext::new(scan_ctx).with_selection(job.selection);
        let filter = (!job.selected_modules.is_empty()).then_some(job.selected_modules.as_slice());
        job.engine
            .clean_all(&clean_ctx, filter, false)
            .map_err(|e| e.to_string())
    }));
    match result {
        Ok(res) => res,
        Err(_) => Err("Clean task panicked".to_string()),
    }
}

impl App {
    pub(super) fn spawn_scan_task(&mut self, cancel: CancelToken) -> Task<Message> {
        self.scan_id = self.scan_id.wrapping_add(1);
        let scan_id = self.scan_id;
        let job = ScanJob {
            engine: Arc::clone(&self.engine),
            retention: RetentionPolicy {
                keep_generations: Some(self.keep_generations),
                older_than_days: self.older_than_days,
            },
            cancel,
        };

        let (tx, rx) = iced::futures::channel::oneshot::channel();
        let spawn_res = std::thread::Builder::new()
            .name("bit-janitor-scan".to_string())
            .spawn(move || {
                let _ = tx.send(execute_scan_job(job));
            });

        if let Err(err) = spawn_res {
            return Task::done(Message::ScanFinished(
                scan_id,
                ScanTaskResult::Failed(format!("Failed to spawn scan thread: {err}")),
            ));
        }

        Task::perform(
            async move {
                rx.await.unwrap_or_else(|_| {
                    ScanTaskResult::Failed("Scan thread exited unexpectedly".to_string())
                })
            },
            move |res| Message::ScanFinished(scan_id, res),
        )
    }

    pub(super) fn spawn_clean_task(&self) -> Task<Message> {
        let selected_modules: Vec<String> = self
            .selection
            .selected_module_summaries()
            .into_iter()
            .map(|m| m.module_id)
            .collect();
        let job = CleanJob {
            engine: Arc::clone(&self.engine),
            retention: RetentionPolicy {
                keep_generations: Some(self.keep_generations),
                older_than_days: self.older_than_days,
            },
            selection: self.selection.to_item_selection(),
            selected_modules,
        };

        let (tx, rx) = iced::futures::channel::oneshot::channel();
        let spawn_res = std::thread::Builder::new()
            .name("bit-janitor-clean".to_string())
            .spawn(move || {
                let _ = tx.send(execute_clean_job(job));
            });

        if let Err(err) = spawn_res {
            return Task::done(Message::CleanFinished(Err(format!(
                "Failed to spawn clean thread: {err}"
            ))));
        }

        Task::perform(
            async move {
                rx.await
                    .unwrap_or_else(|_| Err("Clean thread exited unexpectedly".to_string()))
            },
            Message::CleanFinished,
        )
    }
}
