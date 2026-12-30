use crate::core::analyzer::classify::{classify_node, is_virtual_or_firmlink_path};
use crate::core::analyzer::types::{
    AnalysisReport, AnalysisSummary, AnalysisTree, AnalyzeProgress, AnalyzerConfig, AnalyzerNode,
    FootprintCategory, LargeFileEntry, NodeId, NodeKind, SizeMetric, compare_analyzer_nodes,
};
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::sys::disk_usage;
use std::cmp::Ordering;
use std::collections::{HashSet, VecDeque};
use std::fs;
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

struct DirectFileBuffer {
    cap: usize,
    primary: SizeMetric,
    items: Vec<DirectFile>,
    total_count: u64,
}

impl DirectFileBuffer {
    fn new(cap: usize, primary: SizeMetric) -> Self {
        Self {
            cap,
            primary,
            items: Vec::new(),
            total_count: 0,
        }
    }

    fn push(&mut self, file: DirectFile, dir: &mut AnalyzerNode) {
        self.total_count = self.total_count.saturating_add(1);
        if self.cap == 0 {
            fold_omitted_file(dir, file.allocated_bytes, file.apparent_bytes);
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
            for file in self.items.drain(..) {
                fold_omitted_file(dir, file.allocated_bytes, file.apparent_bytes);
            }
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
            fold_omitted_files(dir, &evicted);
        } else {
            fold_omitted_files(dir, &tail);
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

/// Executes a strictly read-only, bounded, iterative traversal of `config.root`.
pub(crate) fn analyze_directory_tree(
    config: &AnalyzerConfig,
    cancel: &CancelToken,
    on_progress: &mut dyn FnMut(&AnalyzeProgress),
) -> Result<AnalysisReport> {
    if config.max_nodes == 0 {
        return Err(CleanerError::InvalidConfig(
            "analyzer max_nodes must be at least 1".into(),
        ));
    }
    cancel.check()?;

    let started = Instant::now();
    let (resolved_root, root_dev) = validate_root(&config.root)?;
    let mut scanner = Scanner::new(config, cancel, on_progress, resolved_root, root_dev);
    scanner.run()?;
    scanner.emit_final_progress()?;
    Ok(scanner.finish(started))
}

fn validate_root(root: &Path) -> Result<(PathBuf, Option<u64>)> {
    let root_meta = fs::metadata(root).map_err(|err| CleanerError::io(root, err))?;
    if !root_meta.is_dir() {
        return Err(CleanerError::InvalidConfig(format!(
            "target path is not a directory: {}",
            root.display()
        )));
    }
    let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    Ok((resolved, metadata_dev(&root_meta)))
}

struct Scanner<'a> {
    config: &'a AnalyzerConfig,
    cancel: &'a CancelToken,
    on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
    platform: HostPlatform,
    resolved_root: PathBuf,
    root_dev: Option<u64>,
    nodes: Vec<AnalyzerNode>,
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
}

impl<'a> Scanner<'a> {
    fn new(
        config: &'a AnalyzerConfig,
        cancel: &'a CancelToken,
        on_progress: &'a mut dyn FnMut(&AnalyzeProgress),
        resolved_root: PathBuf,
        root_dev: Option<u64>,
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
            nodes: vec![root_node],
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

        let entries = match fs::read_dir(&dir_path) {
            Ok(entries) => entries,
            Err(_) => {
                self.record_unreadable(dir_id, dir_path);
                return Ok(());
            }
        };

        let mut direct_files =
            DirectFileBuffer::new(self.config.max_files_per_dir, self.config.metric);
        for entry_res in entries {
            self.tick_entry(&dir_path)?;
            match entry_res {
                Ok(entry) => self.handle_directory_entry(dir_id, entry, &mut direct_files)?,
                Err(_) => self.record_unreadable(dir_id, dir_path.clone()),
            }
        }
        self.commit_direct_files(dir_id, direct_files);
        Ok(())
    }

    fn handle_directory_entry(
        &mut self,
        dir_id: NodeId,
        entry: fs::DirEntry,
        direct_files: &mut DirectFileBuffer,
    ) -> Result<()> {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !self.config.include_hidden && name.starts_with('.') {
            return Ok(());
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                self.record_unreadable(dir_id, path);
                return Ok(());
            }
        };
        if self.should_skip_fs(&path, &meta) {
            self.record_skipped_fs(path);
            return Ok(());
        }
        if meta.file_type().is_dir() {
            self.handle_subdirectory(dir_id, path, name)
        } else {
            self.record_direct_file(dir_id, path, name, &meta, direct_files);
            Ok(())
        }
    }

    fn handle_subdirectory(
        &mut self,
        parent_id: NodeId,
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
        self.measure_overflow_subtree(parent_id, path)
    }

    fn record_direct_file(
        &mut self,
        dir_id: NodeId,
        path: PathBuf,
        name: String,
        meta: &fs::Metadata,
        direct_files: &mut DirectFileBuffer,
    ) {
        let Some((allocated_bytes, apparent_bytes)) = self.count_file_metrics(meta) else {
            return;
        };
        let category = classify_node(&name, &path, NodeKind::File);
        if meta.file_type().is_file() {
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
        if buffer.items.is_empty() {
            return;
        }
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

    fn measure_overflow_subtree(&mut self, anchor_id: NodeId, start_dir: PathBuf) -> Result<()> {
        let mut stack = vec![start_dir];
        self.nodes[anchor_id.0].dir_count = self.nodes[anchor_id.0].dir_count.saturating_add(1);

        while let Some(dir_path) = stack.pop() {
            self.cancel.check()?;
            self.progress.scanned_dirs = self.progress.scanned_dirs.saturating_add(1);
            self.maybe_emit_progress(&dir_path);

            let entries = match fs::read_dir(&dir_path) {
                Ok(entries) => entries,
                Err(_) => {
                    self.record_unreadable(anchor_id, dir_path);
                    continue;
                }
            };
            for entry_res in entries {
                self.tick_entry(&dir_path)?;
                match entry_res {
                    Ok(entry) => self.handle_overflow_entry(anchor_id, entry, &mut stack),
                    Err(_) => self.record_unreadable(anchor_id, dir_path.clone()),
                }
            }
        }
        Ok(())
    }

    fn handle_overflow_entry(
        &mut self,
        anchor_id: NodeId,
        entry: fs::DirEntry,
        stack: &mut Vec<PathBuf>,
    ) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !self.config.include_hidden && name.starts_with('.') {
            return;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                self.record_unreadable(anchor_id, path);
                return;
            }
        };
        if self.should_skip_fs(&path, &meta) {
            self.record_skipped_fs(path);
            return;
        }
        if meta.file_type().is_dir() {
            self.nodes[anchor_id.0].dir_count = self.nodes[anchor_id.0].dir_count.saturating_add(1);
            stack.push(path);
            return;
        }
        self.record_overflow_file(anchor_id, path, name, &meta);
    }

    fn record_overflow_file(
        &mut self,
        anchor_id: NodeId,
        path: PathBuf,
        name: String,
        meta: &fs::Metadata,
    ) {
        let Some((allocated_bytes, apparent_bytes)) = self.count_file_metrics(meta) else {
            return;
        };
        if meta.file_type().is_file() {
            let category = classify_node(&name, &path, NodeKind::File);
            self.consider_largest_file(&LargeFileCandidate {
                name: &name,
                path: &path,
                parent_id: anchor_id,
                category,
                allocated_bytes,
                apparent_bytes,
            });
        }
        fold_omitted_file(
            &mut self.nodes[anchor_id.0],
            allocated_bytes,
            apparent_bytes,
        );
    }

    fn count_file_metrics(&mut self, meta: &fs::Metadata) -> Option<(u64, u64)> {
        let (allocated, apparent, hardlink_key) = entry_metrics(meta);
        if let Some(key) = hardlink_key
            && !self.seen_hardlinks.insert(key)
        {
            self.hardlink_duplicates_skipped = self.hardlink_duplicates_skipped.saturating_add(1);
            return None;
        }
        self.progress.scanned_files = self.progress.scanned_files.saturating_add(1);
        self.progress.scanned_allocated_bytes = self
            .progress
            .scanned_allocated_bytes
            .saturating_add(allocated);
        self.progress.scanned_apparent_bytes = self
            .progress
            .scanned_apparent_bytes
            .saturating_add(apparent);
        Some((allocated, apparent))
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

    fn should_skip_fs(&self, path: &Path, meta: &fs::Metadata) -> bool {
        if meta.file_type().is_dir()
            && is_virtual_or_firmlink_path(path, &self.resolved_root, self.platform)
        {
            return true;
        }
        if self.config.one_file_system
            && let (Some(root_dev), Some(entry_dev)) = (self.root_dev, metadata_dev(meta))
            && entry_dev != root_dev
        {
            return true;
        }
        false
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
        let tree = AnalysisTree::new(self.nodes, largest_files);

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

fn fold_omitted_files(dir: &mut AnalyzerNode, omitted: &[DirectFile]) {
    for file in omitted {
        fold_omitted_file(dir, file.allocated_bytes, file.apparent_bytes);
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
fn entry_metrics(meta: &fs::Metadata) -> (u64, u64, Option<(u64, u64)>) {
    use std::os::unix::fs::MetadataExt;
    let allocated = meta.blocks().saturating_mul(512);
    let apparent = meta.len();
    let hardlink_key = (meta.nlink() > 1).then(|| (meta.dev(), meta.ino()));
    (allocated, apparent, hardlink_key)
}

#[cfg(not(unix))]
fn entry_metrics(meta: &fs::Metadata) -> (u64, u64, Option<(u64, u64)>) {
    let len = meta.len();
    (len, len, None)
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
