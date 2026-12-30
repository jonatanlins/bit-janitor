use super::workers::{format_panic_payload, spawn_worker};
use crate::core::analyzer::{
    AnalysisTree, AnalyzeProgress, AnalyzerConfig, AnalyzerNode, FootprintCategory, LargeFileEntry,
    NodeId, NodeKind, SizeMetric, analyze_path,
};
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::CleanerError;
use crate::core::format::format_bytes;
use crate::gui::copy::shorten_home_path;
use crate::gui::state::{
    AnalyzeTaskResult, AnalyzerEntryFilter, AnalyzerPhase, AnalyzerState, App, LogCategory,
    MAX_VISIBLE_ENTRIES, Message,
};
use iced::Task;
use iced::futures::channel::mpsc;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

const MAX_CACHED_LARGEST_FILES: usize = 20;

struct FileCandidateRef<'a> {
    name: &'a str,
    path: &'a Path,
    parent_id: NodeId,
    category: Option<FootprintCategory>,
    allocated_bytes: u64,
    apparent_bytes: u64,
}

impl FileCandidateRef<'_> {
    const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }

    fn into_entry(self) -> LargeFileEntry {
        LargeFileEntry {
            name: self.name.to_string(),
            path: self.path.to_path_buf(),
            parent_id: self.parent_id,
            category: self.category,
            allocated_bytes: self.allocated_bytes,
            apparent_bytes: self.apparent_bytes,
        }
    }
}

fn compare_file_candidates(
    a: &FileCandidateRef<'_>,
    b: &FileCandidateRef<'_>,
    metric: SizeMetric,
) -> Ordering {
    b.size(metric)
        .cmp(&a.size(metric))
        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
        .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
        .then_with(|| a.path.cmp(b.path))
}

fn push_global_largest_files<'a>(
    tree: &'a AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
    seen_paths: &mut HashSet<&'a Path>,
    out: &mut Vec<FileCandidateRef<'a>>,
) {
    for entry in tree.largest_files() {
        if entry.size(metric) == 0 || !tree.is_descendant_of(entry.parent_id, focus) {
            continue;
        }
        if seen_paths.insert(entry.path.as_path()) {
            out.push(FileCandidateRef {
                name: &entry.name,
                path: entry.path.as_path(),
                parent_id: entry.parent_id,
                category: entry.category,
                allocated_bytes: entry.allocated_bytes,
                apparent_bytes: entry.apparent_bytes,
            });
        }
    }
}

fn push_subtree_retained_files<'a>(
    tree: &'a AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
    seen_paths: &mut HashSet<&'a Path>,
    out: &mut Vec<FileCandidateRef<'a>>,
) {
    let mut stack = vec![focus];
    while let Some(node_id) = stack.pop() {
        let Some(node) = tree.node(node_id) else {
            continue;
        };
        if node.is_dir() {
            stack.extend(node.children.iter().copied());
            continue;
        }
        if matches!(node.kind, NodeKind::File)
            && node.size(metric) > 0
            && let Some(parent_id) = node.parent
            && seen_paths.insert(node.path.as_path())
        {
            out.push(FileCandidateRef {
                name: &node.name,
                path: node.path.as_path(),
                parent_id,
                category: node.category,
                allocated_bytes: node.allocated_bytes,
                apparent_bytes: node.apparent_bytes,
            });
        }
    }
}

fn collect_cached_largest_files(
    tree: &AnalysisTree,
    focus: NodeId,
    metric: SizeMetric,
) -> Vec<LargeFileEntry> {
    let mut seen_paths = HashSet::new();
    let mut candidates = Vec::new();
    push_global_largest_files(tree, focus, metric, &mut seen_paths, &mut candidates);
    push_subtree_retained_files(tree, focus, metric, &mut seen_paths, &mut candidates);

    if candidates.len() > MAX_CACHED_LARGEST_FILES {
        candidates.select_nth_unstable_by(MAX_CACHED_LARGEST_FILES, |a, b| {
            compare_file_candidates(a, b, metric)
        });
        candidates.truncate(MAX_CACHED_LARGEST_FILES);
    }
    candidates.sort_by(|a, b| compare_file_candidates(a, b, metric));
    candidates
        .into_iter()
        .map(FileCandidateRef::into_entry)
        .collect()
}

impl AnalyzerState {
    /// Advances and returns the monotonic feedback-generation token.
    pub fn bump_feedback_generation(&mut self) -> u64 {
        self.feedback_generation = self.feedback_generation.wrapping_add(1);
        self.feedback_generation
    }

    /// Clears both `last_error` and `feedback_notice` and invalidates pending reveal feedback.
    pub fn clear_feedback(&mut self) {
        self.bump_feedback_generation();
        self.last_error = None;
        self.feedback_notice = None;
    }

    /// Clears `feedback_notice` and invalidates pending reveal feedback.
    pub fn clear_feedback_notice(&mut self) {
        self.bump_feedback_generation();
        self.feedback_notice = None;
    }

    /// Replaces feedback with an informational notice and invalidates pending reveal feedback.
    pub fn set_feedback_notice(&mut self, notice: impl Into<String>) {
        self.bump_feedback_generation();
        self.last_error = None;
        self.feedback_notice = Some(notice.into());
    }

    /// Replaces feedback with an error message and invalidates pending reveal feedback.
    pub fn set_feedback_error(&mut self, err: impl Into<String>) {
        self.bump_feedback_generation();
        self.feedback_notice = None;
        self.last_error = Some(err.into());
    }

    /// Returns the currently focused node in the cached analysis tree, falling back to root.
    pub fn focused_node(&self) -> Option<&AnalyzerNode> {
        let report = self.report.as_ref()?;
        report
            .tree
            .node(self.current_node)
            .or_else(|| Some(report.tree.root()))
    }

    /// Returns `true` when the currently focused node has a parent inside the analyzed tree.
    pub fn can_navigate_up(&self) -> bool {
        self.focused_node().and_then(|node| node.parent).is_some()
    }

    /// Returns the total number of cached direct children matching the active `entry_filter`.
    pub fn filtered_entry_count(&self) -> usize {
        match self.entry_filter {
            AnalyzerEntryFilter::All => self.cached_sorted_children.len(),
            AnalyzerEntryFilter::DirectoriesOnly => self.cached_direct_dir_count,
            AnalyzerEntryFilter::FilesOnly => self.cached_direct_file_count,
        }
    }

    /// Recomputes cached derived view data for the current `report`, `current_node`, and `metric`.
    pub fn refresh_view_cache(&mut self) {
        let Some(report) = &self.report else {
            self.cached_insights.clear();
            self.cached_sorted_children.clear();
            self.cached_largest_files.clear();
            self.cached_direct_dir_count = 0;
            self.cached_direct_file_count = 0;
            self.visible_entries_limit = MAX_VISIBLE_ENTRIES;
            return;
        };

        let focused_id = if report.tree.node(self.current_node).is_some() {
            self.current_node
        } else {
            report.tree.root_id()
        };
        let sorted = report.tree.children_sorted(focused_id, self.metric);
        let mut dir_count = 0usize;
        let mut file_count = 0usize;
        let mut sorted_ids = Vec::with_capacity(sorted.len());
        for child in sorted {
            if child.is_dir() {
                dir_count += 1;
            } else {
                file_count += 1;
            }
            sorted_ids.push(child.id);
        }

        self.cached_sorted_children = sorted_ids;
        self.cached_direct_dir_count = dir_count;
        self.cached_direct_file_count = file_count;
        self.cached_insights = report.insights_for(focused_id, self.metric);
        self.cached_largest_files =
            collect_cached_largest_files(&report.tree, focused_id, self.metric);
    }

    /// Resolves `target_input`, expanding a leading `~` against `home_dir`.
    pub fn resolve_target_path(&self, home_dir: Option<&Path>) -> Result<PathBuf, String> {
        let trimmed = self.target_input.trim();
        if trimmed.is_empty() {
            return Err("Enter a directory path to analyze.".to_string());
        }
        if trimmed == "~" {
            return home_dir
                .map(Path::to_path_buf)
                .ok_or_else(|| "Home directory could not be determined.".to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("~/") {
            let relative = rest.trim_start_matches('/');
            return home_dir
                .map(|home| {
                    if relative.is_empty() {
                        home.to_path_buf()
                    } else {
                        home.join(relative)
                    }
                })
                .ok_or_else(|| "Home directory could not be determined.".to_string());
        }
        Ok(PathBuf::from(trimmed))
    }
}

pub(crate) fn reveal_command_spec(
    path: &Path,
    platform: HostPlatform,
) -> Result<(&'static str, Vec<OsString>), String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|err| format!("Cannot reveal {}: {err}", path.display()))?;
    match platform {
        HostPlatform::MacOs => Ok((
            "open",
            vec![OsString::from("-R"), path.as_os_str().to_os_string()],
        )),
        HostPlatform::Linux => {
            let target_dir = if meta.is_dir() {
                path
            } else {
                path.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
            };
            Ok(("xdg-open", vec![target_dir.as_os_str().to_os_string()]))
        }
    }
}

pub(crate) fn run_reveal_command(program: &str, args: &[OsString]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|err| format!("Failed to open file manager ({program}): {err}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let detail = stderr.trim();
    if detail.is_empty() {
        Err(format!(
            "File manager ({program}) exited unsuccessfully ({})",
            output.status
        ))
    } else {
        Err(format!(
            "File manager ({program}) exited unsuccessfully ({}): {detail}",
            output.status
        ))
    }
}

fn execute_analyze_job(
    run_id: u64,
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    tx: &mpsc::UnboundedSender<Message>,
) -> AnalyzeTaskResult {
    let mut on_progress = |progress: &AnalyzeProgress| {
        if tx
            .unbounded_send(Message::AnalyzerProgress(run_id, progress.clone()))
            .is_err()
        {
            cancel.cancel();
        }
    };
    match analyze_path(config, cancel, &mut on_progress) {
        Ok(_) if cancel.is_cancelled() => AnalyzeTaskResult::Cancelled,
        Ok(report) => AnalyzeTaskResult::Completed(Arc::new(report)),
        Err(CleanerError::Cancelled) => AnalyzeTaskResult::Cancelled,
        Err(err) => AnalyzeTaskResult::Failed(err.to_string()),
    }
}

fn spawn_analyze_task(run_id: u64, config: AnalyzerConfig, cancel: CancelToken) -> Task<Message> {
    let (tx, rx) = mpsc::unbounded();
    let spawn_res = std::thread::Builder::new()
        .name("bit-janitor-analyze".to_string())
        .spawn(move || {
            let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                execute_analyze_job(run_id, &config, &cancel, &tx)
            })) {
                Ok(res) => res,
                Err(payload) => {
                    AnalyzeTaskResult::Failed(format_panic_payload("Disk analyzer", payload))
                }
            };
            let _ = tx.unbounded_send(Message::AnalyzerFinished(run_id, outcome));
        });

    if let Err(err) = spawn_res {
        return Task::done(Message::AnalyzerFinished(
            run_id,
            AnalyzeTaskResult::Failed(format!("Failed to spawn analyzer thread: {err}")),
        ));
    }

    Task::stream(rx)
}

impl App {
    pub(super) fn handle_analyzer_message(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::AnalyzerTargetChanged(input) => self.handle_analyzer_target_changed(input),
            Message::AnalyzerSelectPreset(path) => self.handle_analyzer_select_preset(path),
            Message::StartAnalyze => self.handle_start_analyze(),
            Message::CancelAnalyze => self.handle_cancel_analyze(),
            Message::AnalyzerProgress(run_id, progress) => {
                self.handle_analyzer_progress(run_id, progress)
            }
            Message::AnalyzerFinished(run_id, result) => {
                self.handle_analyzer_finished(run_id, result)
            }
            Message::AnalyzerSelectNode(node_id) => self.handle_analyzer_select_node(node_id),
            Message::AnalyzerNavigateUp => self.handle_analyzer_navigate_up(),
            Message::AnalyzerSetMetric(metric) => self.handle_analyzer_set_metric(metric),
            Message::AnalyzerToggleOneFs(one_fs) => {
                self.analyzer.one_file_system = one_fs;
                Task::none()
            }
            Message::AnalyzerSetEntryFilter(filter) => {
                self.analyzer.entry_filter = filter;
                self.analyzer.visible_entries_limit = MAX_VISIBLE_ENTRIES;
                Task::none()
            }
            Message::AnalyzerShowMoreEntries => {
                self.analyzer.visible_entries_limit = self
                    .analyzer
                    .visible_entries_limit
                    .saturating_add(MAX_VISIBLE_ENTRIES);
                Task::none()
            }
            Message::AnalyzerCopyPath(path) => self.handle_analyzer_copy_path(path),
            Message::AnalyzerRevealPath(path) => self.handle_analyzer_reveal_path(path),
            Message::AnalyzerRevealFinished(feedback_gen, path, result) => {
                self.handle_analyzer_reveal_finished(feedback_gen, path, result)
            }
            Message::AnalyzerDismissNotice => {
                self.analyzer.clear_feedback();
                Task::none()
            }
            _ => Task::none(),
        }
    }

    fn handle_analyzer_target_changed(&mut self, input: String) -> Task<Message> {
        self.analyzer.target_input = input;
        self.analyzer.clear_feedback();
        Task::none()
    }

    fn handle_analyzer_select_preset(&mut self, path: PathBuf) -> Task<Message> {
        self.analyzer.target_input = path.to_string_lossy().into_owned();
        self.handle_start_analyze()
    }

    fn handle_start_analyze(&mut self) -> Task<Message> {
        let target = match self.analyzer.resolve_target_path(self.home_dir.as_deref()) {
            Ok(path) => path,
            Err(err) => {
                self.analyzer.set_feedback_error(err);
                return Task::none();
            }
        };

        self.cancel_active_analyze();
        self.analyzer.run_id = self.analyzer.run_id.wrapping_add(1);
        let run_id = self.analyzer.run_id;
        self.analyzer.phase = AnalyzerPhase::Running;
        self.analyzer.progress = None;
        self.analyzer.clear_feedback();
        self.last_frame = None;

        let cancel = CancelToken::new();
        self.analyzer.active_cancel = Some(cancel.clone());
        let config = AnalyzerConfig::new(target.clone())
            .with_metric(self.analyzer.metric)
            .with_one_file_system(self.analyzer.one_file_system);

        let display = shorten_home_path(&target, self.home_dir.as_deref());
        self.push_log(
            LogCategory::Scan,
            false,
            format!("[analyzer] Analyzing {display} (read-only)..."),
        );

        spawn_analyze_task(run_id, config, cancel)
    }

    fn handle_cancel_analyze(&mut self) -> Task<Message> {
        if self.analyzer.is_running() {
            self.cancel_active_analyze();
            self.analyzer.set_feedback_notice("Analysis cancelled.");
            self.push_log(LogCategory::Scan, true, "[analyzer] Analysis cancelled.");
        }
        Task::none()
    }

    fn handle_analyzer_progress(
        &mut self,
        run_id: u64,
        progress: AnalyzeProgress,
    ) -> Task<Message> {
        if run_id == self.analyzer.run_id && self.analyzer.is_running() {
            self.analyzer.progress = Some(progress);
        }
        Task::none()
    }

    fn handle_analyzer_finished(
        &mut self,
        run_id: u64,
        result: AnalyzeTaskResult,
    ) -> Task<Message> {
        if run_id != self.analyzer.run_id {
            return Task::none();
        }
        self.analyzer.phase = AnalyzerPhase::Idle;
        self.analyzer.active_cancel = None;
        self.analyzer.progress = None;
        self.last_frame = None;

        match result {
            AnalyzeTaskResult::Completed(report) => self.apply_completed_analysis(report),
            AnalyzeTaskResult::Cancelled => {
                self.analyzer.set_feedback_notice("Analysis cancelled.");
                self.push_log(LogCategory::Scan, true, "[analyzer] Analysis cancelled.");
            }
            AnalyzeTaskResult::Failed(err) => {
                self.analyzer
                    .set_feedback_error(format!("Analysis failed: {err}"));
                self.push_log(
                    LogCategory::Error,
                    false,
                    format!("[error] Disk analysis failed: {err}"),
                );
            }
        }
        Task::none()
    }

    fn apply_completed_analysis(&mut self, report: Arc<crate::core::analyzer::AnalysisReport>) {
        let display = shorten_home_path(&report.root_path, self.home_dir.as_deref());
        let total = format_bytes(report.summary.size(self.analyzer.metric));
        self.push_log(
            LogCategory::Scan,
            false,
            format!(
                "[analyzer] Analyzed {display}: {total} across {} files and {} folders ({} ms).",
                report.summary.file_count, report.summary.dir_count, report.summary.duration_ms
            ),
        );
        self.analyzer.target_input = report.root_path.to_string_lossy().into_owned();
        self.analyzer.current_node = report.tree.root_id();
        self.analyzer.visible_entries_limit = MAX_VISIBLE_ENTRIES;
        self.analyzer.clear_feedback();
        self.analyzer.report = Some(report);
        self.analyzer.refresh_view_cache();
    }

    fn handle_analyzer_select_node(&mut self, node_id: NodeId) -> Task<Message> {
        let valid_dir = self
            .analyzer
            .report
            .as_ref()
            .and_then(|r| r.tree.node(node_id))
            .is_some_and(AnalyzerNode::is_dir);
        if valid_dir {
            self.analyzer.current_node = node_id;
            self.analyzer.visible_entries_limit = MAX_VISIBLE_ENTRIES;
            self.analyzer.clear_feedback_notice();
            self.analyzer.refresh_view_cache();
        }
        Task::none()
    }

    fn handle_analyzer_navigate_up(&mut self) -> Task<Message> {
        if let Some(parent_id) = self.analyzer.focused_node().and_then(|n| n.parent) {
            self.analyzer.current_node = parent_id;
            self.analyzer.visible_entries_limit = MAX_VISIBLE_ENTRIES;
            self.analyzer.clear_feedback_notice();
            self.analyzer.refresh_view_cache();
        }
        Task::none()
    }

    fn handle_analyzer_set_metric(&mut self, metric: SizeMetric) -> Task<Message> {
        self.analyzer.metric = metric;
        self.analyzer.refresh_view_cache();
        Task::none()
    }

    fn handle_analyzer_copy_path(&mut self, path: PathBuf) -> Task<Message> {
        let display = shorten_home_path(&path, self.home_dir.as_deref());
        self.analyzer
            .set_feedback_notice(format!("Path copied to clipboard: {display}"));
        iced::clipboard::write(path.to_string_lossy().into_owned())
    }

    fn handle_analyzer_reveal_path(&mut self, path: PathBuf) -> Task<Message> {
        let (program, args) = match reveal_command_spec(&path, HostPlatform::current()) {
            Ok(spec) => spec,
            Err(err) => {
                self.record_analyzer_reveal_error(err);
                return Task::none();
            }
        };
        let reveal_gen = self.analyzer.bump_feedback_generation();
        spawn_worker(
            "bit-janitor-reveal",
            "File manager reveal",
            move || run_reveal_command(program, &args),
            Err,
            move |res| Message::AnalyzerRevealFinished(reveal_gen, path, res),
        )
    }

    fn handle_analyzer_reveal_finished(
        &mut self,
        feedback_gen: u64,
        path: PathBuf,
        result: Result<(), String>,
    ) -> Task<Message> {
        if feedback_gen != self.analyzer.feedback_generation {
            return Task::none();
        }
        match result {
            Ok(()) => {
                let display = shorten_home_path(&path, self.home_dir.as_deref());
                self.analyzer
                    .set_feedback_notice(format!("Opened in file manager: {display}"));
            }
            Err(err) => self.record_analyzer_reveal_error(err),
        }
        Task::none()
    }

    fn record_analyzer_reveal_error(&mut self, err: String) {
        self.analyzer.set_feedback_error(err.clone());
        self.push_log(LogCategory::Error, false, format!("[analyzer] {err}"));
    }
}
