use super::TrashModule;
use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{
    assert_safe_user_clean_dir, measure_path_bytes_cancellable, safe_remove_dir_contents,
    safe_remove_file,
};
use crate::core::types::{RiskLevel, ScanItem, ScanReport};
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
        return Ok(ScanReport::for_module(module, true, None, items, warnings));
    }

    let (files_count, files_bytes) =
        inspect_subdir(&trash_dir.join("files"), cancel, &mut warnings)?;
    let (info_count, info_bytes) = inspect_subdir(&trash_dir.join("info"), cancel, &mut warnings)?;
    let (expunged_count, expunged_bytes) =
        inspect_subdir(&trash_dir.join("expunged"), cancel, &mut warnings)?;
    let dirsizes_bytes = inspect_directorysizes(&trash_dir.join("directorysizes"), &mut warnings);

    let total_bytes = files_bytes
        .saturating_add(info_bytes)
        .saturating_add(expunged_bytes)
        .saturating_add(dirsizes_bytes);
    let has_content = files_count > 0 || info_count > 0 || expunged_count > 0 || dirsizes_bytes > 0;

    if has_content {
        items.push(ScanItem {
            id: "trash:user".to_string(),
            title: "User Trash".to_string(),
            description: TrashModule::format_item_description(files_count, trash_dir),
            path: Some(trash_dir.to_path_buf()),
            size_bytes: total_bytes,
            size_estimated: false,
            risk_level: RiskLevel::Moderate,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        });
    }

    Ok(ScanReport::for_module(module, true, None, items, warnings))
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
    warnings: &mut Vec<String>,
) -> Result<(usize, u64)> {
    cancel.check()?;
    match fs::symlink_metadata(sub) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => {
            warnings.push(format!(
                "Skipping {} because it is a symlink or not a directory",
                sub.display()
            ));
            return Ok((0, 0));
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => {
            warnings.push(format!("Cannot inspect {}: {err}", sub.display()));
            return Ok((0, 0));
        }
    }

    let entries = match fs::read_dir(sub) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(format!("Cannot read {}: {err}", sub.display()));
            return Ok((0, 0));
        }
    };

    let mut count = 0usize;
    let mut bytes = 0u64;
    for entry_res in entries {
        cancel.check()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        count += 1;
        bytes = bytes.saturating_add(measure_path_bytes_cancellable(&entry.path(), cancel)?);
    }

    Ok((count, bytes))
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

fn clear_directorysizes(path: &Path) -> Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
            let len = meta.len();
            safe_remove_file(path)?;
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
    freed = freed.saturating_add(clear_directorysizes(&trash_dir.join("directorysizes"))?);
    Ok(freed)
}
