use crate::core::analyzer::types::{
    AnalysisTree, FootprintCategory, LargeFileEntry, NodeId, NodeKind, SizeMetric,
};
use std::cmp::Ordering;
use std::path::Path;

/// Borrowed view of an individual file, ranked by [`FileRef::cmp_largest_first`].
#[derive(Debug, Clone, Copy)]
pub struct FileRef<'a> {
    pub name: &'a str,
    pub path: &'a Path,
    pub parent_id: NodeId,
    pub category: Option<FootprintCategory>,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
}

impl<'a> From<&'a LargeFileEntry> for FileRef<'a> {
    fn from(entry: &'a LargeFileEntry) -> Self {
        Self {
            name: &entry.name,
            path: &entry.path,
            parent_id: entry.parent_id,
            category: entry.category,
            allocated_bytes: entry.allocated_bytes,
            apparent_bytes: entry.apparent_bytes,
        }
    }
}

impl FileRef<'_> {
    /// Returns this file's size according to `metric`.
    pub const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }

    /// Orders larger files first, breaking ties by the other size and then by path.
    pub fn cmp_largest_first(&self, other: &FileRef<'_>, metric: SizeMetric) -> Ordering {
        other
            .size(metric)
            .cmp(&self.size(metric))
            .then_with(|| other.apparent_bytes.cmp(&self.apparent_bytes))
            .then_with(|| other.allocated_bytes.cmp(&self.allocated_bytes))
            .then_with(|| self.path.cmp(other.path))
    }

    /// Copies this view into an owned entry.
    pub fn to_entry(&self) -> LargeFileEntry {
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

impl AnalysisTree {
    /// Iterates the individually known files below `focus`: the global largest files followed by
    /// the files retained as nodes. A file present in both is yielded twice.
    pub fn known_files_under(&self, focus: NodeId) -> impl Iterator<Item = FileRef<'_>> {
        let global = self
            .largest_files()
            .iter()
            .filter(move |entry| self.is_descendant_of(entry.parent_id, focus))
            .map(FileRef::from);

        let mut stack = vec![focus];
        let retained = std::iter::from_fn(move || {
            while let Some(node) = stack.pop().map(|id| self.node(id)) {
                let Some(node) = node else {
                    continue;
                };
                if node.is_dir() {
                    stack.extend(node.children.iter().copied());
                } else if matches!(node.kind, NodeKind::File)
                    && let Some(parent_id) = node.parent
                {
                    return Some(FileRef {
                        name: &node.name,
                        path: &node.path,
                        parent_id,
                        category: node.category,
                        allocated_bytes: node.allocated_bytes,
                        apparent_bytes: node.apparent_bytes,
                    });
                }
            }
            None
        });
        global.chain(retained)
    }
}
