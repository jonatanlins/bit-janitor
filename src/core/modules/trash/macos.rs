use super::TrashModule;
use crate::core::cancel::CancelToken;
use crate::core::error::Result;
use crate::core::safety::{measure_path_bytes_cancellable, safe_remove_dir_contents_filtered};
use crate::core::types::{RiskLevel, ScanItem, ScanReport};
use std::fs::{self, ReadDir};
use std::io::ErrorKind;
use std::path::Path;

const MACOS_TRASH_IGNORED_NAMES: &[&str] = &[".DS_Store", ".localized"];

enum MacOsTrashDir {
    Entries(ReadDir),
    Empty(Vec<String>),
    PermissionDenied,
}

fn macos_fda_reason() -> String {
    "macOS denied access to ~/.Trash (grant Full Disk Access to BitJanitor or your terminal in System Settings -> Privacy & Security -> Full Disk Access to inspect and empty Trash)".to_string()
}

pub(super) fn scan_macos_trash(
    module: &TrashModule,
    trash_dir: &Path,
    cancel: &CancelToken,
) -> Result<ScanReport> {
    cancel.check()?;
    let entries = match open_macos_trash_dir(trash_dir) {
        MacOsTrashDir::Entries(rd) => rd,
        MacOsTrashDir::Empty(warnings) => {
            return Ok(ScanReport::for_module(
                module,
                true,
                None,
                Vec::new(),
                warnings,
            ));
        }
        MacOsTrashDir::PermissionDenied => {
            return Ok(ScanReport::unavailable(
                module,
                macos_fda_reason(),
                Vec::new(),
            ));
        }
    };

    let (count, total_bytes) = measure_macos_trash_entries(entries, cancel)?;
    let mut items = Vec::new();
    if count > 0 {
        items.push(ScanItem {
            id: "trash:user".to_string(),
            title: "User Trash".to_string(),
            description: TrashModule::format_item_description(count, trash_dir),
            path: Some(trash_dir.to_path_buf()),
            size_bytes: total_bytes,
            size_estimated: false,
            risk_level: RiskLevel::Moderate,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        });
    }

    Ok(ScanReport::for_module(
        module,
        true,
        None,
        items,
        Vec::new(),
    ))
}

fn open_macos_trash_dir(trash_dir: &Path) -> MacOsTrashDir {
    match fs::symlink_metadata(trash_dir) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => {
            return MacOsTrashDir::Empty(vec![format!(
                "Skipping Trash directory because {} is a symlink or not a directory",
                trash_dir.display()
            )]);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return MacOsTrashDir::Empty(Vec::new()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return MacOsTrashDir::PermissionDenied;
        }
        Err(err) => {
            return MacOsTrashDir::Empty(vec![format!(
                "Cannot inspect {}: {err}",
                trash_dir.display()
            )]);
        }
    }

    match fs::read_dir(trash_dir) {
        Ok(rd) => MacOsTrashDir::Entries(rd),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => MacOsTrashDir::PermissionDenied,
        Err(err) => {
            MacOsTrashDir::Empty(vec![format!("Cannot read {}: {err}", trash_dir.display())])
        }
    }
}

fn measure_macos_trash_entries(entries: ReadDir, cancel: &CancelToken) -> Result<(usize, u64)> {
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    for entry_res in entries {
        cancel.check()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name();
        if MACOS_TRASH_IGNORED_NAMES.contains(&name.to_string_lossy().as_ref()) {
            continue;
        }
        count += 1;
        total_bytes =
            total_bytes.saturating_add(measure_path_bytes_cancellable(&entry.path(), cancel)?);
    }
    Ok((count, total_bytes))
}

pub(super) fn empty_macos_trash_dir(trash_dir: &Path, home_dir: &Path) -> Result<u64> {
    safe_remove_dir_contents_filtered(trash_dir, Some(home_dir), |name| name == ".localized")
}
