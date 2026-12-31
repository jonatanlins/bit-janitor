mod inspect;
mod policy;
mod remove;
mod validate;

#[cfg(test)]
mod tests;

pub use inspect::{
    DirInspectOutcome, InspectedDir, ReclaimableSize, inspect_user_clean_dir,
    inspect_user_clean_dir_cancellable, inspect_user_clean_dir_opt, measure_cache_dir,
    measure_cache_dir_cancellable, measure_path_bytes, measure_path_bytes_cancellable,
    resolve_safe_user_clean_dirs,
};
pub use remove::{
    safe_remove_dir_all, safe_remove_dir_all_under, safe_remove_dir_contents,
    safe_remove_dir_contents_filtered, safe_remove_file, safe_remove_file_under,
    safe_remove_user_dir_contents,
};
pub use validate::{
    assert_safe_direct_delete, assert_safe_direct_delete_under, assert_safe_user_clean_dir,
    canonical_or_normalized,
};
