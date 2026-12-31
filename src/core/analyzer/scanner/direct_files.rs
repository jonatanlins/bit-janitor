use super::omitted::{OmittedCategorySample, fold_omitted_file, record_omitted_category};
use crate::core::analyzer::types::{
    AnalyzerNode, FootprintCategory, OmittedCategoryTotal, SizeMetric,
};
use std::cmp::Ordering;
use std::path::PathBuf;

pub(super) struct DirectFile {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) category: Option<FootprintCategory>,
    pub(super) allocated_bytes: u64,
    pub(super) apparent_bytes: u64,
}

impl DirectFile {
    const fn size(&self, metric: SizeMetric) -> u64 {
        match metric {
            SizeMetric::Allocated => self.allocated_bytes,
            SizeMetric::Apparent => self.apparent_bytes,
        }
    }
}

/// Bounded buffer of a directory's own files. Evicted files fold into the directory's omitted totals.
pub(super) struct DirectFileBuffer {
    cap: usize,
    primary: SizeMetric,
    pub(super) items: Vec<DirectFile>,
    pub(super) total_count: u64,
    pub(super) omitted_categories: Vec<OmittedCategoryTotal>,
}

impl DirectFileBuffer {
    pub(super) fn new(cap: usize, primary: SizeMetric) -> Self {
        Self {
            cap,
            primary,
            items: Vec::new(),
            total_count: 0,
            omitted_categories: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, file: DirectFile, dir: &mut AnalyzerNode) {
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

    pub(super) fn compact_to(&mut self, keep: usize, dir: &mut AnalyzerNode) {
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

pub(super) fn compare_direct_files(a: &DirectFile, b: &DirectFile, metric: SizeMetric) -> Ordering {
    b.size(metric)
        .cmp(&a.size(metric))
        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
        .then_with(|| b.allocated_bytes.cmp(&a.allocated_bytes))
        .then_with(|| a.name.cmp(&b.name))
}
