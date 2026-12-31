use crate::core::analyzer::classify::{classify_node, is_virtual_or_firmlink_path};
use crate::core::analyzer::dir_walk::{
    DirFd, DirStream, EntryMeta, cstr_to_os_str, max_open_overflow_dirs,
};
use crate::core::analyzer::types::{
    AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzeProgress, AnalyzerConfig, AnalyzerNode,
    FootprintCategory, LargeFileEntry, NodeId, NodeKind, OmittedCategoryTotal, SizeMetric,
    compare_analyzer_nodes,
};
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::sys::disk_usage;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CANCEL_CHECK_STRIDE: u64 = 256;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(75);

struct DirectFile {
    name: String,
    path: PathBuf,
    category: Option<FootprintCategory>,
    allocated_bytes: u64,
    apparent_bytes: u64,
}

impl DirectFile {
    const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }
}

struct OmittedCategorySample<'a> {
    category: FootprintCategory,
    allocated_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    sample_path: &'a Path,
    sample_is_dir: bool,
}

struct DirectFileBuffer {
    cap: usize,
    primary: SizeMetric,
    items: Vec<DirectFile>,
    total_count: u64,
    omitted_categories: Vec<OmittedCategoryTotal>,
}

impl DirectFileBuffer {
    fn new(cap: usize, primary: SizeMetric) -> Self {
        Self {
            cap,
            primary,
            items: Vec::new(),
            total_count: 0,
            omitted_categories: Vec::new(),
        }
    }

    fn push(&mut self, file: DirectFile, dir: &mut AnalyzerNode) {
        self.total_count = self.total_count.saturating_add(1);
        if self.cap == 0 {
            self.fold_single_omitted(dir, &file);
            return;
        }
        self.items.push(file);
        let threshold = self.cap.saturating_mul(2);
        if self.items.len() >= threshold {
            self.compact_to(self.cap, dir);
        }
    }

    fn compact_to(&mut self, keep: usize, dir: &mut AnalyzerNode) {
        if self.items.len() <= keep {
            return;
        }
        if keep == 0 {
            let drained = std::mem::take(&mut self.items);
            self.fold_slice_omitted(dir, &drained);
            return;
        }
        let secondary_quota = if keep >= 2 { (keep / 4).max(1) } else { 0 };
        let primary_quota = keep - secondary_quota;
        let primary = self.primary;

        self.items
            .sort_by(|a, b| compare_direct_files(a, b, primary));
        let mut tail = self.items.split_off(primary_quota);
        if secondary_quota > 0 {
            let secondary = primary.other();
            tail.sort_by(|a, b| compare_direct_files(a, b, secondary));
            let evicted = tail.split_off(secondary_quota.min(tail.len()));
            self.items.extend(tail);
            self.fold_slice_omitted(dir, &evicted);
        } else {
            self.fold_slice_omitted(dir, &tail);
        }
    }

    fn fold_single_omitted(&mut self, dir: &mut AnalyzerNode, file: &DirectFile) {
        fold_omitted_file(dir, file.allocated_bytes, file.apparent_bytes);
        if let Some(category) = file.category {
            record_omitted_category(
                &mut self.omitted_categories,
                OmittedCategorySample {
                    category,
                    allocated_bytes: file.allocated_bytes,
                    apparent_bytes: file.apparent_bytes,
                    file_count: 1,
                    dir_count: 0,
                    sample_path: &file.path,
                    sample_is_dir: false,
                },
            );
        }
    }

    fn fold_slice_omitted(&mut self, dir: &mut AnalyzerNode, omitted: &[DirectFile]) {
        for file in omitted {
            self.fold_single_omitted(dir, file);
        }
    }
}

struct LargeFileCandidate<'a> {
    name: &'a str,
    path: &'a Path,
    parent_id: NodeId,
    category: Option<FootprintCategory>,
    allocated_bytes: u64,
    apparent_bytes: u64,
}

struct OverflowCategoryRollup {
    category: FootprintCategory,
    dir_path: PathBuf,
    allocated_bytes: u64,
    apparent_bytes: u64,
}

struct PendingOverflowDir {
    display_name: String,
    path: PathBuf,
}

struct OverflowFrame {
    path: PathBuf,
    stream: Option<DirStream>,
    pending_dirs: Vec<PendingOverflowDir>,
    category_rollup: Option<OverflowCategoryRollup>,
}

struct OverflowWalkState {
    stack: Vec<OverflowFrame>,
    open_streams: usize,
    peak_open_streams: usize,
    peak_pending_dirs: usize,
}

impl OverflowWalkState {
    fn new(initial: OverflowFrame) -> Self {
        Self {
            stack: vec![initial],
            open_streams: 1,
            peak_open_streams: 1,
            peak_pending_dirs: 0,
        }
    }

    fn push_open(&mut self, frame: OverflowFrame) {
        self.stack.push(frame);
        self.open_streams += 1;
        self.peak_open_streams = self.peak_open_streams.max(self.open_streams);
    }

    fn record_pending_peak(&mut self) {
        let total_pending: usize = self.stack.iter().map(|f| f.pending_dirs.len()).sum();
        self.peak_pending_dirs = self.peak_pending_dirs.max(total_pending);
    }

    fn has_enclosing_category(&self) -> bool {
        self.stack.iter().any(|f| f.category_rollup.is_some())
    }

    fn topmost_open_frame_index(&self) -> Option<usize> {
        self.stack.iter().rposition(|frame| frame.stream.is_some())
    }

    fn active_category_rollup_up_to_mut(
        &mut self,
        max_frame_idx: usize,
    ) -> Option<&mut OverflowCategoryRollup> {
        self.stack
            .iter_mut()
            .take(max_frame_idx.saturating_add(1))
            .find_map(|f| f.category_rollup.as_mut())
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OverflowWalkMetrics {
    pub peak_open_streams: usize,
    pub peak_pending_dirs: usize,
}

/// Executes a strictly read-only, bounded, iterative traversal of `config.root`.
pub(crate) fn analyze_directory_tree(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
) -> Result<AnalysisReport> {
    let (report, _) =
        analyze_directory_tree_inner(config, cancel, on_progress, max_open_overflow_dirs())?;
    Ok(report)
}

#[cfg(test)]
pub(crate) fn analyze_directory_tree_with_open_limit(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    max_open_dirs: usize,
) -> Result<(AnalysisReport, OverflowWalkMetrics)> {
    let mut noop = |_: &AnalyzeProgress| {};
    analyze_directory_tree_inner(config, cancel, &mut noop, max_open_dirs.max(1))
}

#[cfg(test)]
pub(crate) fn analyze_directory_tree_with_simulated_fd_cap(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    max_open_dirs: usize,
    simulated_fd_cap: usize,
) -> Result<(AnalysisReport, OverflowWalkMetrics)> {
    if config.max_nodes == 0 {
        return Err(CleanerError::InvalidConfig(
            "analyzer max_nodes must be at least 1".into(),
        ));
    }
    cancel.check()?;
    let started = Instant::now();
    let (resolved_root, root_dev, root_fd) = validate_root(&config.root)?;
    let mut noop = |_: &AnalyzeProgress| {};
    let mut scanner = Scanner::new(
        config,
        cancel,
        &mut noop,
        resolved_root,
        root_dev,
        root_fd,
        max_open_dirs.max(1),
    );
    scanner.simulated_overflow_fd_cap = Some(simulated_fd_cap);
    scanner.run()?;
    scanner.emit_final_progress()?;
    let metrics = scanner.overflow_metrics;
    Ok((scanner.finish(started), metrics))
}

fn analyze_directory_tree_inner(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
    max_open_dirs: usize,
) -> Result<(AnalysisReport, OverflowWalkMetricsSnapshot)> {
    if config.max_nodes == 0 {
        return Err(CleanerError::InvalidConfig(
            "analyzer max_nodes must be at least 1".into(),
        ));
    }
    cancel.check()?;

    let started = Instant::now();
    let (resolved_root, root_dev, root_fd) = validate_root(&config.root)?;
    let mut scanner = Scanner::new(
        config,
        cancel,
        on_progress,
        resolved_root,
        root_dev,
        root_fd,
        max_open_dirs,
    );
    scanner.run()?;
    scanner.emit_final_progress()?;
    let metrics = scanner.overflow_metrics;
    Ok((scanner.finish(started), metrics))
}

#[cfg(test)]
type OverflowWalkMetricsSnapshot = OverflowWalkMetrics;

#[cfg(not(test))]
#[derive(Debug, Clone, Copy, Default)]
struct OverflowWalkMetricsSnapshot {
    peak_open_streams: usize,
    peak_pending_dirs: usize,
}

fn validate_root(root: &Path) -> Result<(PathBuf, Option<u64>, Option<DirFd>)> {
    let root_meta = fs::metadata(root).map_err(|err| CleanerError::io(root, err))?;
    if !root_meta.is_dir() {
        return Err(CleanerError::InvalidConfig(format!(
            "target path is not a directory: {}",
            root.display()
        )));
    }
    let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let root_fd = DirFd::open_root(&resolved).ok();
    let root_dev = root_fd
        .as_ref()
        .and_then(|fd| fd.metadata().ok())
        .map(|meta| meta.dev)
        .or_else(|| metadata_dev(&root_meta));
    Ok((resolved, root_dev, root_fd))
}

struct Scanner<'a> {
    config: &'a AnalyzerConfig,
    cancel: &'a CancelToken,
    on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
    platform: HostPlatform,
    resolved_root: PathBuf,
    root_dev: Option<u64>,
    root_fd: Option<DirFd>,
    max_open_dirs: usize,
    nodes: Vec<AnalyzerNode>,
    omitted_categories: BTreeMap<NodeId, Vec<OmittedCategoryTotal>>,
    work_queue: VecDeque<NodeId>,
    largest_by_allocated: Vec<LargeFileEntry>,
    largest_by_apparent: Vec<LargeFileEntry>,
    seen_hardlinks: HashSet<(u64, u64)>,
    unreadable_entries: u64,
    unreadable_samples: Vec<PathBuf>,
    skipped_other_fs_count: u64,
    skipped_other_fs_samples: Vec<PathBuf>,
    hardlink_duplicates_skipped: u64,
    truncated: bool,
    entries_seen: u64,
    progress: AnalyzeProgress,
    emitted_any: bool,
    last_emit: Instant,
    overflow_metrics: OverflowWalkMetricsSnapshot,
    #[cfg(test)]
    simulated_overflow_fd_cap: Option<usize>,
}

impl<'a> Scanner<'a> {
    fn new(
        config: &'a AnalyzerConfig,
        cancel: &'a CancelToken,
        on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
        resolved_root: PathBuf,
        root_dev: Option<u64>,
        root_fd: Option<DirFd>,
        max_open_dirs: usize,
    ) -> Self {
        let root_node = new_root_node(&resolved_root);
        let progress = initial_progress(&resolved_root);
        let work_queue = VecDeque::from([NodeId::ROOT]);

        Self {
            config,
            cancel,
            on_progress,
            platform: HostPlatform::current(),
            resolved_root,
            root_dev,
            root_fd,
            max_open_dirs,
            nodes: vec![root_node],
            omitted_categories: BTreeMap::new(),
            work_queue,
            largest_by_allocated: Vec::new(),
            largest_by_apparent: Vec::new(),
            seen_hardlinks: HashSet::new(),
            unreadable_entries: 0,
            unreadable_samples: Vec::new(),
            skipped_other_fs_count: 0,
            skipped_other_fs_samples: Vec::new(),
            hardlink_duplicates_skipped: 0,
            truncated: false,
            entries_seen: 0,
            progress,
            emitted_any: false,
            last_emit: Instant::now(),
            overflow_metrics: OverflowWalkMetricsSnapshot::default(),
            #[cfg(test)]
            simulated_overflow_fd_cap: None,
        }
    }

    fn run(&mut self) -> Result<()> {
        while let Some(dir_id) = self.work_queue.pop_front() {
            self.cancel.check()?;
            self.expand_directory(dir_id)?;
        }
        Ok(())
    }

    fn expand_directory(&mut self, dir_id: NodeId) -> Result<()> {
        let dir_path = self.nodes[dir_id.0].path.clone();
        self.progress.scanned_dirs = self.progress.scanned_dirs.saturating_add(1);
        self.maybe_emit_progress(&dir_path);

        let mut stream = match self.open_directory_stream(dir_id, &dir_path) {
            Ok(stream) => stream,
            Err(_) => {
                self.record_unreadable(dir_id, dir_path);
                return Ok(());
            }
        };
        if dir_id != NodeId::ROOT && self.should_skip_opened_dir(&dir_path, &stream) {
            self.record_skipped_fs(dir_path);
            return Ok(());
        }

        let mut direct_files =
            DirectFileBuffer::new(self.config.max_files_per_dir, self.config.metric);
        while let Some(entry_res) = stream.next_entry() {
            self.tick_entry(&dir_path)?;
            match entry_res {
                Ok(c_name) => {
                    self.handle_directory_entry(
                        dir_id,
                        &dir_path,
                        &stream,
                        &c_name,
                        &mut direct_files,
                    )?;
                }
                Err(_) => self.record_unreadable(dir_id, dir_path.clone()),
            }
        }
        self.commit_direct_files(dir_id, direct_files);
        Ok(())
    }

    fn open_directory_stream(&self, dir_id: NodeId, dir_path: &Path) -> io::Result<DirStream> {
        let Some(root_fd) = &self.root_fd else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root directory descriptor is unavailable",
            ));
        };
        if dir_id == NodeId::ROOT {
            return root_fd.open_self_stream();
        }
        let rel = dir_path
            .strip_prefix(&self.resolved_root)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path outside scan root"))?;
        root_fd.open_rel_nofollow(rel)
    }

    fn open_rel_nofollow_stream(&self, dir_path: &Path) -> io::Result<DirStream> {
        let Some(root_fd) = &self.root_fd else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "root directory descriptor is unavailable",
            ));
        };
        let rel = dir_path
            .strip_prefix(&self.resolved_root)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path outside scan root"))?;
        root_fd.open_rel_nofollow(rel)
    }

    fn handle_directory_entry(
        &mut self,
        dir_id: NodeId,
        dir_path: &Path,
        stream: &DirStream,
        c_name: &CStr,
        direct_files: &mut DirectFileBuffer,
    ) -> Result<()> {
        if !self.config.include_hidden && c_name.to_bytes().starts_with(b".") {
            return Ok(());
        }
        let os_name = cstr_to_os_str(c_name);
        let path = dir_path.join(os_name);
        let meta = match stream.stat_child_nofollow(c_name) {
            Ok(meta) => meta,
            Err(_) => {
                self.record_unreadable(dir_id, path);
                return Ok(());
            }
        };
        if self.should_skip_fs(&path, meta.is_dir, Some(meta.dev)) {
            self.record_skipped_fs(path);
            return Ok(());
        }
        let name = os_name.to_string_lossy().into_owned();
        if meta.is_dir {
            self.handle_subdirectory(dir_id, stream, c_name, path, name)
        } else {
            self.record_direct_file(dir_id, path, name, &meta, direct_files);
            Ok(())
        }
    }

    fn handle_subdirectory(
        &mut self,
        parent_id: NodeId,
        parent_stream: &DirStream,
        c_name: &CStr,
        path: PathBuf,
        name: String,
    ) -> Result<()> {
        if self.nodes.len() < self.config.max_nodes {
            let child_id = NodeId(self.nodes.len());
            let category = classify_node(&name, &path, NodeKind::Directory);
            let node = new_dir_node(child_id, Some(parent_id), name, path, category);
            self.nodes.push(node);
            self.nodes[parent_id.0].children.push(child_id);
            self.work_queue.push_back(child_id);
            return Ok(());
        }

        self.nodes[parent_id.0].truncated = true;
        self.truncated = true;
        self.measure_overflow_subtree(parent_id, parent_stream, c_name, path, name)
    }

    fn record_direct_file(
        &mut self,
        dir_id: NodeId,
        path: PathBuf,
        name: String,
        meta: &EntryMeta,
        direct_files: &mut DirectFileBuffer,
    ) {
        let Some((allocated_bytes, apparent_bytes)) = self.count_file_metrics(meta) else {
            return;
        };
        let category = classify_node(&name, &path, NodeKind::File);
        if meta.is_file {
            self.consider_largest_file(&LargeFileCandidate {
                name: &name,
                path: &path,
                parent_id: dir_id,
                category,
                allocated_bytes,
                apparent_bytes,
            });
        }
        direct_files.push(
            DirectFile {
                name,
                path,
                category,
                allocated_bytes,
                apparent_bytes,
            },
            &mut self.nodes[dir_id.0],
        );
    }

    fn commit_direct_files(&mut self, dir_id: NodeId, mut buffer: DirectFileBuffer) {
        self.nodes[dir_id.0].direct_file_count = buffer.total_count;
        if !buffer.items.is_empty() {
            buffer.compact_to(self.config.max_files_per_dir, &mut self.nodes[dir_id.0]);
            let capped_len = buffer.items.len();
            let remaining_slots = self.config.max_nodes.saturating_sub(self.nodes.len());
            let retain = capped_len.min(remaining_slots);
            if retain < capped_len {
                self.nodes[dir_id.0].truncated = true;
                self.truncated = true;
                buffer.compact_to(retain, &mut self.nodes[dir_id.0]);
            }

            let metric = self.config.metric;
            buffer
                .items
                .sort_by(|a, b| compare_direct_files(a, b, metric));
            for file in buffer.items {
                let child_id = NodeId(self.nodes.len());
                self.nodes.push(new_file_node(child_id, dir_id, file));
                self.nodes[dir_id.0].children.push(child_id);
            }
        }
        if !buffer.omitted_categories.is_empty() {
            let entry = self.omitted_categories.entry(dir_id).or_default();
            merge_omitted_categories(entry, buffer.omitted_categories);
        }
    }

    fn measure_overflow_subtree(
        &mut self,
        anchor_id: NodeId,
        parent_stream: &DirStream,
        child_name: &CStr,
        start_dir: PathBuf,
        start_display_name: String,
    ) -> Result<()> {
        self.nodes[anchor_id.0].dir_count = self.nodes[anchor_id.0].dir_count.saturating_add(1);
        self.progress.scanned_dirs = self.progress.scanned_dirs.saturating_add(1);
        self.maybe_emit_progress(&start_dir);

        let stream = match parent_stream.open_child_nofollow(child_name) {
            Ok(stream) => stream,
            Err(_) => {
                self.record_unreadable(anchor_id, start_dir);
                return Ok(());
            }
        };
        if self.should_skip_opened_dir(&start_dir, &stream) {
            self.record_skipped_fs(start_dir);
            return Ok(());
        }

        let initial = new_overflow_frame(&start_display_name, start_dir, stream, false);
        let mut walk = OverflowWalkState::new(initial);
        while !walk.stack.is_empty() {
            self.cancel.check()?;
            self.step_overflow_walk(anchor_id, &mut walk)?;
        }
        self.overflow_metrics.peak_open_streams = self
            .overflow_metrics
            .peak_open_streams
            .max(walk.peak_open_streams);
        self.overflow_metrics.peak_pending_dirs = self
            .overflow_metrics
            .peak_pending_dirs
            .max(walk.peak_pending_dirs);
        Ok(())
    }

    fn step_overflow_walk(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
    ) -> Result<()> {
        let has_stream = walk
            .stack
            .last()
            .is_some_and(|frame| frame.stream.is_some());
        if has_stream {
            self.step_overflow_stream_frame(anchor_id, walk)
        } else {
            self.step_overflow_pending_frame(anchor_id, walk)
        }
    }

    fn step_overflow_stream_frame(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
    ) -> Result<()> {
        let (dir_path, next_item) = {
            let Some(frame) = walk.stack.last_mut() else {
                return Ok(());
            };
            let next = frame.stream.as_mut().and_then(DirStream::next_entry);
            (frame.path.clone(), next)
        };
        match next_item {
            None => self.finish_overflow_frame(anchor_id, walk, true),
            Some(Err(_)) => {
                self.tick_entry(&dir_path)?;
                self.record_unreadable(anchor_id, dir_path);
            }
            Some(Ok(c_name)) => {
                self.tick_entry(&dir_path)?;
                self.handle_overflow_stream_entry(anchor_id, walk, &dir_path, &c_name)?;
            }
        }
        Ok(())
    }

    fn handle_overflow_stream_entry(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        dir_path: &Path,
        c_name: &CStr,
    ) -> Result<()> {
        if !self.config.include_hidden && c_name.to_bytes().starts_with(b".") {
            return Ok(());
        }
        let os_name = cstr_to_os_str(c_name);
        let entry_path = dir_path.join(os_name);
        let meta = {
            let Some(stream) = walk.stack.last().and_then(|f| f.stream.as_ref()) else {
                return Ok(());
            };
            match stream.stat_child_nofollow(c_name) {
                Ok(meta) => meta,
                Err(_) => {
                    self.record_unreadable(anchor_id, entry_path);
                    return Ok(());
                }
            }
        };
        if self.should_skip_fs(&entry_path, meta.is_dir, Some(meta.dev)) {
            self.record_skipped_fs(entry_path);
            return Ok(());
        }
        let display_name = os_name.to_string_lossy().into_owned();
        if !meta.is_dir {
            let max_frame_idx = walk.stack.len().saturating_sub(1);
            self.record_overflow_file(
                anchor_id,
                walk,
                max_frame_idx,
                entry_path,
                display_name,
                &meta,
            );
            return Ok(());
        }
        self.descend_overflow_child(anchor_id, walk, c_name, entry_path, display_name)
    }

    fn descend_overflow_child(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        c_name: &CStr,
        child_path: PathBuf,
        display_name: String,
    ) -> Result<()> {
        self.nodes[anchor_id.0].dir_count = self.nodes[anchor_id.0].dir_count.saturating_add(1);
        if walk.open_streams >= self.max_open_dirs {
            return self.spill_top_overflow_frame(
                anchor_id,
                walk,
                PendingOverflowDir {
                    display_name,
                    path: child_path,
                },
            );
        }
        match self.open_child_overflow_stream(walk, c_name) {
            Ok(Some(child_stream)) => {
                self.push_opened_overflow_child(walk, child_path, display_name, child_stream);
            }
            Ok(None) => return Ok(()),
            Err(err) if is_fd_exhausted(&err) => {
                self.spill_top_overflow_frame(
                    anchor_id,
                    walk,
                    PendingOverflowDir {
                        display_name,
                        path: child_path,
                    },
                )?;
            }
            Err(_) => self.record_unreadable(anchor_id, child_path),
        }
        Ok(())
    }

    fn open_child_overflow_stream(
        &self,
        walk: &OverflowWalkState,
        c_name: &CStr,
    ) -> io::Result<Option<DirStream>> {
        let Some(stream) = walk.stack.last().and_then(|f| f.stream.as_ref()) else {
            return Ok(None);
        };
        #[cfg(test)]
        if self
            .simulated_overflow_fd_cap
            .is_some_and(|cap| walk.open_streams.saturating_add(1) > cap)
        {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        stream.open_child_nofollow(c_name).map(Some)
    }

    fn open_rel_overflow_stream(
        &self,
        #[cfg_attr(not(test), allow(unused_variables))] walk: &OverflowWalkState,
        dir_path: &Path,
    ) -> io::Result<DirStream> {
        #[cfg(test)]
        if let Some(cap) = self.simulated_overflow_fd_cap {
            let needed = dir_path
                .strip_prefix(&self.resolved_root)
                .map(|rel| rel.components().count().clamp(1, 2))
                .unwrap_or(1);
            if walk.open_streams.saturating_add(needed) > cap {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
        }
        self.open_rel_nofollow_stream(dir_path)
    }

    fn push_opened_overflow_child(
        &mut self,
        walk: &mut OverflowWalkState,
        child_path: PathBuf,
        display_name: String,
        child_stream: DirStream,
    ) {
        if self.should_skip_opened_dir(&child_path, &child_stream) {
            self.record_skipped_fs(child_path);
            return;
        }
        self.progress.scanned_dirs = self.progress.scanned_dirs.saturating_add(1);
        self.maybe_emit_progress(&child_path);
        let enclosing_cat = walk.has_enclosing_category();
        let frame = new_overflow_frame(&display_name, child_path, child_stream, enclosing_cat);
        walk.push_open(frame);
    }

    fn spill_top_overflow_frame(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        first_pending: PendingOverflowDir,
    ) -> Result<()> {
        let Some(frame_idx) = walk.stack.len().checked_sub(1) else {
            return Ok(());
        };
        self.spill_overflow_frame_at(anchor_id, walk, frame_idx, Some(first_pending))
    }

    fn spill_overflow_frame_at(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        frame_idx: usize,
        first_pending: Option<PendingOverflowDir>,
    ) -> Result<()> {
        let (dir_path, maybe_stream) = {
            let Some(frame) = walk.stack.get_mut(frame_idx) else {
                return Ok(());
            };
            (frame.path.clone(), frame.stream.take())
        };
        let Some(mut stream) = maybe_stream else {
            return Ok(());
        };
        walk.open_streams = walk.open_streams.saturating_sub(1);

        let mut pending: Vec<PendingOverflowDir> = first_pending.into_iter().collect();
        while let Some(entry_res) = stream.next_entry() {
            self.tick_entry(&dir_path)?;
            match entry_res {
                Ok(c_name) => {
                    self.collect_spilled_entry(
                        anchor_id,
                        walk,
                        frame_idx,
                        &dir_path,
                        &stream,
                        &c_name,
                        &mut pending,
                    );
                }
                Err(_) => self.record_unreadable(anchor_id, dir_path.clone()),
            }
        }
        drop(stream);
        pending.reverse();
        if let Some(frame) = walk.stack.get_mut(frame_idx) {
            frame.pending_dirs.extend(pending);
        }
        walk.record_pending_peak();
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_spilled_entry(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        frame_idx: usize,
        dir_path: &Path,
        stream: &DirStream,
        c_name: &CStr,
        pending: &mut Vec<PendingOverflowDir>,
    ) {
        if !self.config.include_hidden && c_name.to_bytes().starts_with(b".") {
            return;
        }
        let os_name = cstr_to_os_str(c_name);
        let entry_path = dir_path.join(os_name);
        let meta = match stream.stat_child_nofollow(c_name) {
            Ok(meta) => meta,
            Err(_) => {
                self.record_unreadable(anchor_id, entry_path);
                return;
            }
        };
        if self.should_skip_fs(&entry_path, meta.is_dir, Some(meta.dev)) {
            self.record_skipped_fs(entry_path);
            return;
        }
        let display_name = os_name.to_string_lossy().into_owned();
        if meta.is_dir {
            self.nodes[anchor_id.0].dir_count = self.nodes[anchor_id.0].dir_count.saturating_add(1);
            pending.push(PendingOverflowDir {
                display_name,
                path: entry_path,
            });
        } else {
            self.record_overflow_file(anchor_id, walk, frame_idx, entry_path, display_name, &meta);
        }
    }

    fn step_overflow_pending_frame(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
    ) -> Result<()> {
        let next_dir = walk
            .stack
            .last_mut()
            .and_then(|frame| frame.pending_dirs.pop());
        let Some(pending) = next_dir else {
            self.finish_overflow_frame(anchor_id, walk, false);
            return Ok(());
        };
        match self.open_pending_overflow_stream(anchor_id, walk, &pending.path)? {
            Ok(child_stream) => {
                self.push_opened_overflow_child(
                    walk,
                    pending.path,
                    pending.display_name,
                    child_stream,
                );
            }
            Err(_) => self.record_unreadable(anchor_id, pending.path),
        }
        Ok(())
    }

    fn open_pending_overflow_stream(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        dir_path: &Path,
    ) -> Result<io::Result<DirStream>> {
        loop {
            match self.open_rel_overflow_stream(walk, dir_path) {
                Ok(stream) => return Ok(Ok(stream)),
                Err(err) if is_fd_exhausted(&err) => {
                    // Component-by-component `open_rel_nofollow` holds two FDs across each step;
                    // spill additional open ancestor frames to free enough descriptor capacity.
                    let Some(open_idx) = walk.topmost_open_frame_index() else {
                        return Ok(Err(err));
                    };
                    self.spill_overflow_frame_at(anchor_id, walk, open_idx, None)?;
                }
                Err(err) => return Ok(Err(err)),
            }
        }
    }

    fn finish_overflow_frame(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        had_open_stream: bool,
    ) {
        let Some(frame) = walk.stack.pop() else {
            return;
        };
        if had_open_stream {
            walk.open_streams = walk.open_streams.saturating_sub(1);
        }
        if let Some(rollup) = frame.category_rollup
            && (rollup.allocated_bytes > 0 || rollup.apparent_bytes > 0)
        {
            let entry = self.omitted_categories.entry(anchor_id).or_default();
            record_omitted_category(
                entry,
                OmittedCategorySample {
                    category: rollup.category,
                    allocated_bytes: rollup.allocated_bytes,
                    apparent_bytes: rollup.apparent_bytes,
                    file_count: 0,
                    dir_count: 1,
                    sample_path: &rollup.dir_path,
                    sample_is_dir: true,
                },
            );
        }
    }

    fn record_overflow_file(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        max_frame_idx: usize,
        path: PathBuf,
        name: String,
        meta: &EntryMeta,
    ) {
        let Some((allocated_bytes, apparent_bytes)) = self.count_file_metrics(meta) else {
            return;
        };
        let file_category = classify_node(&name, &path, NodeKind::File);
        if meta.is_file {
            self.consider_largest_file(&LargeFileCandidate {
                name: &name,
                path: &path,
                parent_id: anchor_id,
                category: file_category,
                allocated_bytes,
                apparent_bytes,
            });
        }
        if let Some(rollup) = walk.active_category_rollup_up_to_mut(max_frame_idx) {
            rollup.allocated_bytes = rollup.allocated_bytes.saturating_add(allocated_bytes);
            rollup.apparent_bytes = rollup.apparent_bytes.saturating_add(apparent_bytes);
        } else if let Some(category) = file_category {
            let entry = self.omitted_categories.entry(anchor_id).or_default();
            record_omitted_category(
                entry,
                OmittedCategorySample {
                    category,
                    allocated_bytes,
                    apparent_bytes,
                    file_count: 1,
                    dir_count: 0,
                    sample_path: &path,
                    sample_is_dir: false,
                },
            );
        }
        fold_omitted_file(
            &mut self.nodes[anchor_id.0],
            allocated_bytes,
            apparent_bytes,
        );
    }

    fn count_file_metrics(&mut self, meta: &EntryMeta) -> Option<(u64, u64)> {
        if meta.nlink > 1 && !self.seen_hardlinks.insert((meta.dev, meta.ino)) {
            self.hardlink_duplicates_skipped = self.hardlink_duplicates_skipped.saturating_add(1);
            return None;
        }
        self.progress.scanned_files = self.progress.scanned_files.saturating_add(1);
        self.progress.scanned_allocated_bytes = self
            .progress
            .scanned_allocated_bytes
            .saturating_add(meta.allocated_bytes);
        self.progress.scanned_apparent_bytes = self
            .progress
            .scanned_apparent_bytes
            .saturating_add(meta.apparent_bytes);
        Some((meta.allocated_bytes, meta.apparent_bytes))
    }

    fn consider_largest_file(&mut self, candidate: &LargeFileCandidate<'_>) {
        let limit = self.config.max_largest_files;
        if limit == 0 || (candidate.allocated_bytes == 0 && candidate.apparent_bytes == 0) {
            return;
        }
        insert_largest_candidate(
            &mut self.largest_by_allocated,
            candidate,
            SizeMetric::Allocated,
            limit,
        );
        insert_largest_candidate(
            &mut self.largest_by_apparent,
            candidate,
            SizeMetric::Apparent,
            limit,
        );
    }

    fn should_skip_fs(&self, path: &Path, is_dir: bool, entry_dev: Option<u64>) -> bool {
        should_skip_entry_fs(
            path,
            &self.resolved_root,
            self.platform,
            self.config.one_file_system,
            self.root_dev,
            entry_dev,
            is_dir,
        )
    }

    fn should_skip_opened_dir(&self, path: &Path, stream: &DirStream) -> bool {
        let opened_dev = stream.metadata().ok().map(|meta| meta.dev);
        self.should_skip_fs(path, true, opened_dev)
    }

    fn record_unreadable(&mut self, owner_id: NodeId, path: PathBuf) {
        self.nodes[owner_id.0].unreadable_count =
            self.nodes[owner_id.0].unreadable_count.saturating_add(1);
        self.unreadable_entries = self.unreadable_entries.saturating_add(1);
        self.progress.unreadable_entries = self.unreadable_entries;
        if self.unreadable_samples.len() < self.config.max_error_samples {
            self.unreadable_samples.push(path);
        }
    }

    fn record_skipped_fs(&mut self, path: PathBuf) {
        self.skipped_other_fs_count = self.skipped_other_fs_count.saturating_add(1);
        if self.skipped_other_fs_samples.len() < self.config.max_error_samples {
            self.skipped_other_fs_samples.push(path);
        }
    }

    fn tick_entry(&mut self, current_dir: &Path) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen.is_multiple_of(CANCEL_CHECK_STRIDE) {
            self.cancel.check()?;
            self.maybe_emit_progress(current_dir);
        }
        Ok(())
    }

    fn maybe_emit_progress(&mut self, current_dir: &Path) {
        if !self.emitted_any || self.last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL {
            self.progress.current_path.clear();
            self.progress.current_path.push(current_dir);
            (self.on_progress)(&self.progress);
            self.emitted_any = true;
            self.last_emit = Instant::now();
        }
    }

    fn emit_final_progress(&mut self) -> Result<()> {
        self.progress.current_path.clone_from(&self.resolved_root);
        (self.on_progress)(&self.progress);
        self.cancel.check()
    }

    fn finish(mut self, started: Instant) -> AnalysisReport {
        rollup_totals(&mut self.nodes);
        sort_all_children(&mut self.nodes, self.config.metric);

        let root = &self.nodes[0];
        let summary = AnalysisSummary {
            allocated_bytes: root.allocated_bytes,
            apparent_bytes: root.apparent_bytes,
            file_count: root.file_count,
            dir_count: root.dir_count,
            unreadable_entries: self.unreadable_entries,
            unreadable_samples: self.unreadable_samples,
            skipped_other_fs_count: self.skipped_other_fs_count,
            skipped_other_fs_samples: self.skipped_other_fs_samples,
            hardlink_duplicates_skipped: self.hardlink_duplicates_skipped,
            truncated: self.truncated,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        let disk = disk_usage(&self.resolved_root).ok();
        let largest_files = merge_largest_files(
            self.largest_by_allocated,
            self.largest_by_apparent,
            self.config.metric,
        );
        let tree = AnalysisTree::with_omitted_categories(
            self.nodes,
            largest_files,
            self.omitted_categories,
        );

        AnalysisReport {
            root_path: self.resolved_root,
            default_metric: self.config.metric,
            one_file_system: self.config.one_file_system,
            include_hidden: self.config.include_hidden,
            disk_usage: disk,
            summary,
            tree,
        }
    }
}

pub(crate) fn should_skip_entry_fs(
    path: &Path,
    resolved_root: &Path,
    platform: HostPlatform,
    one_file_system: bool,
    root_dev: Option<u64>,
    entry_dev: Option<u64>,
    is_dir: bool,
) -> bool {
    if !is_dir {
        return false;
    }
    if is_virtual_or_firmlink_path(path, resolved_root, platform) {
        return true;
    }
    one_file_system && matches!((root_dev, entry_dev), (Some(root), Some(dev)) if dev != root)
}

fn new_overflow_frame(
    display_name: &str,
    path: PathBuf,
    stream: DirStream,
    has_enclosing_category: bool,
) -> OverflowFrame {
    let category_rollup = if has_enclosing_category {
        None
    } else {
        classify_node(display_name, &path, NodeKind::Directory).map(|category| {
            OverflowCategoryRollup {
                category,
                dir_path: path.clone(),
                allocated_bytes: 0,
                apparent_bytes: 0,
            }
        })
    };
    OverflowFrame {
        path,
        stream: Some(stream),
        pending_dirs: Vec::new(),
        category_rollup,
    }
}

fn is_fd_exhausted(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

fn record_omitted_category(
    buckets: &mut Vec<OmittedCategoryTotal>,
    sample: OmittedCategorySample<'_>,
) {
    merge_omitted_category(
        buckets,
        OmittedCategoryTotal {
            category: sample.category,
            allocated_bytes: sample.allocated_bytes,
            apparent_bytes: sample.apparent_bytes,
            file_count: sample.file_count,
            dir_count: sample.dir_count,
            sample_path: sample.sample_path.to_path_buf(),
            sample_is_dir: sample.sample_is_dir,
            sample_allocated_bytes: sample.allocated_bytes,
            sample_apparent_bytes: sample.apparent_bytes,
        },
    );
}

fn merge_omitted_category(buckets: &mut Vec<OmittedCategoryTotal>, item: OmittedCategoryTotal) {
    if item.allocated_bytes == 0 && item.apparent_bytes == 0 {
        return;
    }
    if let Some(existing) = buckets.iter_mut().find(|b| b.category == item.category) {
        existing.allocated_bytes = existing
            .allocated_bytes
            .saturating_add(item.allocated_bytes);
        existing.apparent_bytes = existing.apparent_bytes.saturating_add(item.apparent_bytes);
        existing.file_count = existing.file_count.saturating_add(item.file_count);
        existing.dir_count = existing.dir_count.saturating_add(item.dir_count);
        if is_better_omitted_sample(
            item.sample_allocated_bytes,
            item.sample_apparent_bytes,
            &item.sample_path,
            existing,
        ) {
            existing.sample_path = item.sample_path;
            existing.sample_is_dir = item.sample_is_dir;
            existing.sample_allocated_bytes = item.sample_allocated_bytes;
            existing.sample_apparent_bytes = item.sample_apparent_bytes;
        }
        return;
    }
    buckets.push(item);
}

fn merge_omitted_categories(
    target: &mut Vec<OmittedCategoryTotal>,
    incoming: Vec<OmittedCategoryTotal>,
) {
    for item in incoming {
        merge_omitted_category(target, item);
    }
}

fn is_better_omitted_sample(
    allocated: u64,
    apparent: u64,
    path: &Path,
    current: &OmittedCategoryTotal,
) -> bool {
    (
        allocated.max(apparent),
        apparent,
        allocated,
        std::cmp::Reverse(path),
    ) > (
        current
            .sample_allocated_bytes
            .max(current.sample_apparent_bytes),
        current.sample_apparent_bytes,
        current.sample_allocated_bytes,
        std::cmp::Reverse(current.sample_path.as_path()),
    )
}

fn new_root_node(resolved_root: &Path) -> AnalyzerNode {
    let root_name = display_name(resolved_root);
    let root_cat = classify_node(&root_name, resolved_root, NodeKind::Directory);
    new_dir_node(
        NodeId::ROOT,
        None,
        root_name,
        resolved_root.to_path_buf(),
        root_cat,
    )
}

fn initial_progress(resolved_root: &Path) -> AnalyzeProgress {
    AnalyzeProgress {
        scanned_files: 0,
        scanned_dirs: 0,
        scanned_allocated_bytes: 0,
        scanned_apparent_bytes: 0,
        unreadable_entries: 0,
        current_path: resolved_root.to_path_buf(),
    }
}

fn insert_largest_candidate(
    list: &mut Vec<LargeFileEntry>,
    candidate: &LargeFileCandidate<'_>,
    metric: SizeMetric,
    limit: usize,
) {
    if list.len() >= limit
        && let Some(smallest) = list.last()
        && compare_file_rank(
            candidate.allocated_bytes,
            candidate.apparent_bytes,
            candidate.path,
            smallest,
            metric,
        ) != Ordering::Less
    {
        return;
    }
    list.push(LargeFileEntry {
        name: candidate.name.to_string(),
        path: candidate.path.to_path_buf(),
        parent_id: candidate.parent_id,
        category: candidate.category,
        allocated_bytes: candidate.allocated_bytes,
        apparent_bytes: candidate.apparent_bytes,
    });
    list.sort_by(|a, b| compare_large_files(a, b, metric));
    list.truncate(limit);
}

fn merge_largest_files(
    mut by_allocated: Vec<LargeFileEntry>,
    by_apparent: Vec<LargeFileEntry>,
    metric: SizeMetric,
) -> Vec<LargeFileEntry> {
    by_allocated.extend(by_apparent);
    by_allocated.sort_by(|a, b| a.path.cmp(&b.path));
    by_allocated.dedup_by(|a, b| a.path == b.path);
    by_allocated.sort_by(|a, b| compare_large_files(a, b, metric));
    by_allocated
}

fn new_dir_node(
    id: NodeId,
    parent: Option<NodeId>,
    name: String,
    path: PathBuf,
    category: Option<FootprintCategory>,
) -> AnalyzerNode {
    AnalyzerNode {
        id,
        parent,
        name,
        path,
        kind: NodeKind::Directory,
        category,
        allocated_bytes: 0,
        apparent_bytes: 0,
        file_count: 0,
        dir_count: 0,
        direct_file_count: 0,
        omitted_file_count: 0,
        omitted_allocated_bytes: 0,
        omitted_apparent_bytes: 0,
        unreadable_count: 0,
        truncated: false,
        children: Vec::new(),
    }
}

fn new_file_node(id: NodeId, parent: NodeId, file: DirectFile) -> AnalyzerNode {
    AnalyzerNode {
        id,
        parent: Some(parent),
        name: file.name,
        path: file.path,
        kind: NodeKind::File,
        category: file.category,
        allocated_bytes: file.allocated_bytes,
        apparent_bytes: file.apparent_bytes,
        file_count: 1,
        dir_count: 0,
        direct_file_count: 0,
        omitted_file_count: 0,
        omitted_allocated_bytes: 0,
        omitted_apparent_bytes: 0,
        unreadable_count: 0,
        truncated: false,
        children: Vec::new(),
    }
}

fn fold_omitted_file(dir: &mut AnalyzerNode, allocated_bytes: u64, apparent_bytes: u64) {
    dir.omitted_file_count = dir.omitted_file_count.saturating_add(1);
    dir.omitted_allocated_bytes = dir.omitted_allocated_bytes.saturating_add(allocated_bytes);
    dir.omitted_apparent_bytes = dir.omitted_apparent_bytes.saturating_add(apparent_bytes);
    dir.allocated_bytes = dir.allocated_bytes.saturating_add(allocated_bytes);
    dir.apparent_bytes = dir.apparent_bytes.saturating_add(apparent_bytes);
    dir.file_count = dir.file_count.saturating_add(1);
}

fn rollup_totals(nodes: &mut [AnalyzerNode]) {
    for idx in (1..nodes.len()).rev() {
        let Some(parent_id) = nodes[idx].parent else {
            continue;
        };
        let allocated = nodes[idx].allocated_bytes;
        let apparent = nodes[idx].apparent_bytes;
        let files = nodes[idx].file_count;
        let dirs = nodes[idx]
            .dir_count
            .saturating_add(u64::from(nodes[idx].is_dir()));
        let unreadable = nodes[idx].unreadable_count;

        let parent = &mut nodes[parent_id.0];
        parent.allocated_bytes = parent.allocated_bytes.saturating_add(allocated);
        parent.apparent_bytes = parent.apparent_bytes.saturating_add(apparent);
        parent.file_count = parent.file_count.saturating_add(files);
        parent.dir_count = parent.dir_count.saturating_add(dirs);
        parent.unreadable_count = parent.unreadable_count.saturating_add(unreadable);
    }
}

fn sort_all_children(nodes: &mut [AnalyzerNode], metric: SizeMetric) {
    for idx in 0..nodes.len() {
        let mut children = std::mem::take(&mut nodes[idx].children);
        children.sort_by(|&a, &b| compare_analyzer_nodes(&nodes[a.0], &nodes[b.0], metric));
        nodes[idx].children = children;
    }
}

fn compare_direct_files(a: &DirectFile, b: &DirectFile, metric: SizeMetric) -> Ordering {
    b.size(metric)
        .cmp(&a.size(metric))
        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
        .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
        .then_with(|| a.name.cmp(&b.name))
}

fn compare_file_rank(
    allocated: u64,
    apparent: u64,
    path: &Path,
    other: &LargeFileEntry,
    metric: SizeMetric,
) -> Ordering {
    let candidate_size = match metric {
        SizeMetric::Allocated => allocated,
        SizeMetric::Apparent => apparent,
    };
    other
        .size(metric)
        .cmp(&candidate_size)
        .then_with(|| other.apparent_bytes.cmp(&apparent))
        .then_with(|| other.allocated_bytes.cmp(&allocated))
        .then_with(|| path.cmp(other.path.as_path()))
}

fn compare_large_files(a: &LargeFileEntry, b: &LargeFileEntry, metric: SizeMetric) -> Ordering {
    compare_file_rank(a.allocated_bytes, a.apparent_bytes, &a.path, b, metric)
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(unix)]
fn metadata_dev(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn metadata_dev(_meta: &fs::Metadata) -> Option<u64> {
    None
}
