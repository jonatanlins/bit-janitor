use super::TrashModule;
use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{
    ReclaimableSize, assert_safe_user_clean_dir, safe_remove_dir_contents, safe_remove_file_under,
};
use crate::core::types::ScanReport;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

const TRASH_SUBDIRS: &[&str] = &["files", "info", "expunged"];

pub(super) fn scan_linux_trash(
    module: &TrashModule,
    trash_dir: &Path,
    cancel: &CancelToken,
) -> Result<ScanReport> {
    let mut items = Vec::new();
    let mut warnings = Vec::new();

    if !is_valid_linux_trash_root(trash_dir, &mut warnings) {
        return Ok(ScanReport::for_module_on(
            module,
            HostPlatform::Linux,
            true,
            None,
            items,
            warnings,
        ));
    }

    let mut size = ReclaimableSize::default();
    let files_count = inspect_subdir(&trash_dir.join("files"), cancel, &mut size, &mut warnings)?;
    let info_count = inspect_subdir(&trash_dir.join("info"), cancel, &mut size, &mut warnings)?;
    let expunged_count = inspect_subdir(
        &trash_dir.join("expunged"),
        cancel,
        &mut size,
        &mut warnings,
    )?;
    let dirsizes_bytes = inspect_directorysizes(&trash_dir.join("directorysizes"), &mut warnings);

    let total_bytes = size.bytes().saturating_add(dirsizes_bytes);
    let has_content = files_count > 0 || info_count > 0 || expunged_count > 0 || dirsizes_bytes > 0;

    if has_content {
        items.push(TrashModule::build_trash_item(
            files_count,
            trash_dir,
            total_bytes,
        ));
    }

    Ok(ScanReport::for_module_on(
        module,
        HostPlatform::Linux,
        true,
        None,
        items,
        warnings,
    ))
}

fn is_valid_linux_trash_root(trash_dir: &Path, warnings: &mut Vec<String>) -> bool {
    match fs::symlink_metadata(trash_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => true,
        Ok(_) => {
            warnings.push(format!(
                "Skipping Trash directory because {} is a symlink or not a directory",
                trash_dir.display()
            ));
            false
        }
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => {
            warnings.push(format!("Cannot inspect {}: {err}", trash_dir.display()));
            false
        }
    }
}

fn inspect_subdir(
    sub: &Path,
    cancel: &CancelToken,
    size: &mut ReclaimableSize,
    warnings: &mut Vec<String>,
) -> Result<usize> {
    cancel.check()?;
    let Some(entries) = TrashModule::check_trash_dir(sub, warnings) else {
        return Ok(0);
    };
    TrashModule::measure_dir_entries(entries, cancel, size, |_| false)
}

fn inspect_directorysizes(path: &Path, warnings: &mut Vec<String>) -> u64 {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => meta.len(),
        Ok(_) => {
            warnings.push(format!(
                "Skipping {} because it is a symlink or not a regular file",
                path.display()
            ));
            0
        }
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        Err(err) => {
            warnings.push(format!("Cannot inspect {}: {err}", path.display()));
            0
        }
    }
}

fn clear_subdir(sub: &Path) -> Result<u64> {
    match fs::symlink_metadata(sub) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
            safe_remove_dir_contents(sub)
        }
        Ok(_) => Ok(0),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(0),
        Err(err) => Err(CleanerError::io(sub, err)),
    }
}

fn clear_directorysizes(trash_dir: &Path, path: &Path) -> Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
            let len = meta.len();
            safe_remove_file_under(path, trash_dir)?;
            Ok(len)
        }
        Ok(_) => Ok(0),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(0),
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

pub(super) fn empty_trash_dir(trash_dir: &Path, home_dir: &Path) -> Result<u64> {
    assert_safe_user_clean_dir(trash_dir, home_dir)?;
    let meta = fs::symlink_metadata(trash_dir).map_err(|e| CleanerError::io(trash_dir, e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CleanerError::UnsafePath {
            path: trash_dir.to_path_buf(),
            reason: "refusing to empty Trash through a symlink or non-directory".to_string(),
        });
    }

    // Remove `files/` first; abort before clearing `info/` on error so
    // un-deleted items retain their `.trashinfo` restore metadata.
    let mut freed = 0u64;
    for sub_name in TRASH_SUBDIRS {
        freed = freed.saturating_add(clear_subdir(&trash_dir.join(sub_name))?);
    }
    freed = freed.saturating_add(clear_directorysizes(
        trash_dir,
        &trash_dir.join("directorysizes"),
    )?);
    Ok(freed)
}
