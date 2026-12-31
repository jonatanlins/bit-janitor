mod direct_files;
mod omitted;
mod overflow;

pub(crate) use overflow::{OverflowLimits, OverflowWalkMetrics};

use crate::core::analyzer::classify::{classify_node, is_virtual_or_firmlink_path};
use crate::core::analyzer::dir_walk::{DirFd, DirStream, EntryMeta, cstr_to_os_str};
use crate::core::analyzer::files::FileRef;
use crate::core::analyzer::types::{
    AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzeProgress, AnalyzerConfig, AnalyzerNode,
    FootprintCategory, LargeFileEntry, NodeId, NodeKind, OmittedCategoryTotal, SizeMetric,
    compare_analyzer_nodes,
};
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::sys::disk_usage;
use direct_files::{DirectFile, DirectFileBuffer, compare_direct_files};
use omitted::merge_omitted_categories;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const CANCEL_CHECK_STRIDE: u64 = 256;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(75);

/// Executes a strictly read-only, bounded, iterative traversal of `config.root`.
pub(crate) fn analyze_directory_tree(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
) -> Result<AnalysisReport> {
    let limits = OverflowLimits::for_process();
    let (report, _) = analyze_with_limits(config, cancel, on_progress, limits)?;
    Ok(report)
}

/// Runs the analysis with explicit overflow descriptor limits and returns the peaks it reached.
pub(crate) fn analyze_with_limits(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
    limits: OverflowLimits,
) -> Result<(AnalysisReport, OverflowWalkMetrics)> {
    if config.max_nodes == 0 {
        return Err(CleanerError::InvalidConfig(
            "analyzer max_nodes must be at least 1".into(),
        ));
    }
    cancel.check()?;

    let started = Instant::now();
    let root = validate_root(&config.root)?;
    let mut scanner = Scanner::new(config, cancel, on_progress, root, limits);
    scanner.run()?;
    scanner.emit_final_progress()?;
    let metrics = scanner.overflow_metrics;
    Ok((scanner.finish(started), metrics))
}

struct ScanRoot {
    path: PathBuf,
    dev: Option<u64>,
    fd: Option<DirFd>,
}

fn validate_root(root: &Path) -> Result<ScanRoot> {
    let root_meta = fs::metadata(root).map_err(|err| CleanerError::io(root, err))?;
    if !root_meta.is_dir() {
        return Err(CleanerError::InvalidConfig(format!(
            "target path is not a directory: {}",
            root.display()
        )));
    }
    let path = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let fd = DirFd::open_root(&path).ok();
    let dev = fd
        .as_ref()
        .and_then(|fd| fd.metadata().ok())
        .map(|meta| meta.dev)
        .or_else(|| metadata_dev(&root_meta));
    Ok(ScanRoot { path, dev, fd })
}

struct InspectedEntry {
    name: String,
    path: PathBuf,
    meta: EntryMeta,
}

struct Scanner<'a> {
    config: &'a AnalyzerConfig,
    cancel: &'a CancelToken,
    on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
    platform: HostPlatform,
    resolved_root: PathBuf,
    root_dev: Option<u64>,
    root_fd: Option<DirFd>,
    overflow_limits: OverflowLimits,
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
    overflow_metrics: OverflowWalkMetrics,
}

impl<'a> Scanner<'a> {
    fn new(
        config: &'a AnalyzerConfig,
        cancel: &'a CancelToken,
        on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
        root: ScanRoot,
        overflow_limits: OverflowLimits,
    ) -> Self {
        let root_node = new_root_node(&root.path);
        let progress = initial_progress(&root.path);
        let work_queue = VecDeque::from([NodeId::ROOT]);

        Self {
            config,
            cancel,
            on_progress,
            platform: HostPlatform::current(),
            resolved_root: root.path,
            root_dev: root.dev,
            root_fd: root.fd,
            overflow_limits,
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
            overflow_metrics: OverflowWalkMetrics::default(),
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

        let mut stream = match self.open_directory_stream(&dir_path) {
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

    /// Opens `dir_path` descriptor-relative to the scan root without following symlinks.
    fn open_directory_stream(&self, dir_path: &Path) -> io::Result<DirStream> {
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

    /// Stats one entry of `stream`, returning `None` if it is hidden, unreadable, or on a skipped
    /// filesystem (recording the latter two).
    fn inspect_entry(
        &mut self,
        owner_id: NodeId,
        dir_path: &Path,
        stream: &DirStream,
        c_name: &CStr,
    ) -> Option<InspectedEntry> {
        if !self.config.include_hidden && c_name.to_bytes().starts_with(b".") {
            return None;
        }
        let os_name = cstr_to_os_str(c_name);
        let path = dir_path.join(os_name);
        let Ok(meta) = stream.stat_child_nofollow(c_name) else {
            self.record_unreadable(owner_id, path);
            return None;
        };
        if self.should_skip_fs(&path, meta.is_dir, Some(meta.dev)) {
            self.record_skipped_fs(path);
            return None;
        }
        Some(InspectedEntry {
            name: os_name.to_string_lossy().into_owned(),
            path,
            meta,
        })
    }

    fn handle_directory_entry(
        &mut self,
        dir_id: NodeId,
        dir_path: &Path,
        stream: &DirStream,
        c_name: &CStr,
        direct_files: &mut DirectFileBuffer,
    ) -> Result<()> {
        let Some(InspectedEntry { name, path, meta }) =
            self.inspect_entry(dir_id, dir_path, stream, c_name)
        else {
            return Ok(());
        };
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
            self.consider_largest_file(&FileRef {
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

    fn consider_largest_file(&mut self, candidate: &FileRef<'_>) {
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
    candidate: &FileRef<'_>,
    metric: SizeMetric,
    limit: usize,
) {
    if list.len() >= limit
        && let Some(smallest) = list.last()
        && candidate.cmp_largest_first(&smallest.into(), metric) != Ordering::Less
    {
        return;
    }
    list.push(candidate.to_entry());
    list.sort_by(|a, b| FileRef::from(a).cmp_largest_first(&b.into(), metric));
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
    by_allocated.sort_by(|a, b| FileRef::from(a).cmp_largest_first(&b.into(), metric));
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
