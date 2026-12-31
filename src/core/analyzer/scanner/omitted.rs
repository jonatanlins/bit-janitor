use crate::core::analyzer::types::{AnalyzerNode, FootprintCategory, OmittedCategoryTotal};
use std::path::Path;

pub(super) struct OmittedCategorySample<'a> {
    pub(super) category: FootprintCategory,
    pub(super) allocated_bytes: u64,
    pub(super) apparent_bytes: u64,
    pub(super) file_count: u64,
    pub(super) dir_count: u64,
    pub(super) sample_path: &'a Path,
    pub(super) sample_is_dir: bool,
}

pub(super) fn fold_omitted_file(dir: &mut AnalyzerNode, allocated_bytes: u64, apparent_bytes: u64) {
    dir.omitted_file_count = dir.omitted_file_count.saturating_add(1);
    dir.omitted_allocated_bytes = dir.omitted_allocated_bytes.saturating_add(allocated_bytes);
    dir.omitted_apparent_bytes = dir.omitted_apparent_bytes.saturating_add(apparent_bytes);
    dir.allocated_bytes = dir.allocated_bytes.saturating_add(allocated_bytes);
    dir.apparent_bytes = dir.apparent_bytes.saturating_add(apparent_bytes);
    dir.file_count = dir.file_count.saturating_add(1);
}

pub(super) fn record_omitted_category(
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

pub(super) fn merge_omitted_categories(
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
