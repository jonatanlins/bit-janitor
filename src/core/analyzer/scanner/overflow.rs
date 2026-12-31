//! Incremental, descriptor-capped walk that measures subtrees beyond `max_nodes` without retaining
//! nodes for them (see ADR-0006, "Memory Bounds Without Undercounting").

use super::omitted::{OmittedCategorySample, fold_omitted_file, record_omitted_category};
use super::{InspectedEntry, Scanner};
use crate::core::analyzer::classify::classify_node;
use crate::core::analyzer::dir_walk::{DirStream, max_open_overflow_dirs};
use crate::core::analyzer::files::FileRef;
use crate::core::analyzer::types::{FootprintCategory, NodeId, NodeKind};
use crate::core::error::Result;
use std::ffi::CStr;
use std::io;
use std::path::{Path, PathBuf};

/// Bounds on directory descriptors held open during an overflow walk.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OverflowLimits {
    pub max_open_dirs: usize,
    /// Makes opens beyond this many descriptors fail with `EMFILE`.
    #[cfg(test)]
    pub simulated_fd_cap: Option<usize>,
}

impl OverflowLimits {
    pub(super) fn for_process() -> Self {
        Self {
            max_open_dirs: max_open_overflow_dirs(),
            #[cfg(test)]
            simulated_fd_cap: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct OverflowWalkMetrics {
    pub peak_open_streams: usize,
    pub peak_pending_dirs: usize,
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

impl Scanner<'_> {
    pub(super) fn measure_overflow_subtree(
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

        let start = PendingOverflowDir {
            display_name: start_display_name,
            path: start_dir,
        };
        let initial = new_overflow_frame(start, stream, false);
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
        let frame_idx = walk.stack.len().saturating_sub(1);
        let Some(stream) = walk.stack.last().and_then(|f| f.stream.as_ref()) else {
            return Ok(());
        };
        let Some(entry) = self.inspect_entry(anchor_id, dir_path, stream, c_name) else {
            return Ok(());
        };
        match self.absorb_overflow_entry(anchor_id, walk, frame_idx, entry) {
            Some(child) => self.descend_overflow_child(anchor_id, walk, c_name, child),
            None => Ok(()),
        }
    }

    /// Folds a file into `anchor_id`, or counts a directory and returns it for traversal.
    fn absorb_overflow_entry(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        frame_idx: usize,
        entry: InspectedEntry,
    ) -> Option<PendingOverflowDir> {
        if entry.meta.is_dir {
            let anchor = &mut self.nodes[anchor_id.0];
            anchor.dir_count = anchor.dir_count.saturating_add(1);
            return Some(PendingOverflowDir {
                display_name: entry.name,
                path: entry.path,
            });
        }
        self.record_overflow_file(anchor_id, walk, frame_idx, &entry);
        None
    }

    fn descend_overflow_child(
        &mut self,
        anchor_id: NodeId,
        walk: &mut OverflowWalkState,
        c_name: &CStr,
        child: PendingOverflowDir,
    ) -> Result<()> {
        if walk.open_streams >= self.overflow_limits.max_open_dirs {
            return self.spill_top_overflow_frame(anchor_id, walk, child);
        }
        match self.open_child_overflow_stream(walk, c_name) {
            Ok(Some(stream)) => self.push_opened_overflow_child(walk, child, stream),
            Ok(None) => {}
            Err(err) if is_fd_exhausted(&err) => {
                return self.spill_top_overflow_frame(anchor_id, walk, child);
            }
            Err(_) => self.record_unreadable(anchor_id, child.path),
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
            .overflow_limits
            .simulated_fd_cap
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
        if let Some(cap) = self.overflow_limits.simulated_fd_cap {
            let needed = dir_path
                .strip_prefix(&self.resolved_root)
                .map(|rel| rel.components().count().clamp(1, 2))
                .unwrap_or(1);
            if walk.open_streams.saturating_add(needed) > cap {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
        }
        self.open_directory_stream(dir_path)
    }

    fn push_opened_overflow_child(
        &mut self,
        walk: &mut OverflowWalkState,
        child: PendingOverflowDir,
        child_stream: DirStream,
    ) {
        if self.should_skip_opened_dir(&child.path, &child_stream) {
            self.record_skipped_fs(child.path);
            return;
        }
        self.progress.scanned_dirs = self.progress.scanned_dirs.saturating_add(1);
        self.maybe_emit_progress(&child.path);
        let enclosing_cat = walk.has_enclosing_category();
        let frame = new_overflow_frame(child, child_stream, enclosing_cat);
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
                    if let Some(entry) = self.inspect_entry(anchor_id, &dir_path, &stream, &c_name)
                    {
                        pending
                            .extend(self.absorb_overflow_entry(anchor_id, walk, frame_idx, entry));
                    }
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
            Ok(stream) => self.push_opened_overflow_child(walk, pending, stream),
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
        entry: &InspectedEntry,
    ) {
        let InspectedEntry { name, path, meta } = entry;
        let Some((allocated_bytes, apparent_bytes)) = self.count_file_metrics(meta) else {
            return;
        };
        let file_category = classify_node(name, path, NodeKind::File);
        if meta.is_file {
            self.consider_largest_file(&FileRef {
                name,
                path,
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
                    sample_path: path,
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
}

fn new_overflow_frame(
    dir: PendingOverflowDir,
    stream: DirStream,
    has_enclosing_category: bool,
) -> OverflowFrame {
    let PendingOverflowDir { display_name, path } = dir;
    let category_rollup = if has_enclosing_category {
        None
    } else {
        classify_node(&display_name, &path, NodeKind::Directory).map(|category| {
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
