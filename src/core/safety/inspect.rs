use super::validate::{assert_safe_user_clean_dir, canonical_or_normalized};
use crate::core::cancel::CancelToken;
use crate::core::error::Result;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

fn check_cancel(cancel: Option<&CancelToken>) -> Result<()> {
    if let Some(token) = cancel {
        token.check()?;
    }
    Ok(())
}

fn measure_path_bytes_inner(path: &Path, cancel: Option<&CancelToken>) -> Result<u64> {
    check_cancel(cancel)?;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(0);
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return Ok(meta.len());
    }
    if meta.is_dir() {
        let mut total = 0u64;
        for entry_res in walkdir::WalkDir::new(path).follow_links(false) {
            check_cancel(cancel)?;
            let Ok(entry) = entry_res else {
                continue;
            };
            let Ok(entry_meta) = entry.metadata() else {
                continue;
            };
            if !entry_meta.is_dir() {
                total = total.saturating_add(entry_meta.len());
            }
        }
        Ok(total)
    } else {
        Ok(0)
    }
}

/// Computes the total byte size of a file, symlink, or directory tree without following symlinks.
pub fn measure_path_bytes(path: &Path) -> u64 {
    match measure_path_bytes_inner(path, None) {
        Ok(bytes) => bytes,
        Err(_) => unreachable!("non-cancellable measurement cannot be cancelled"),
    }
}

/// Computes the total byte size of a path without following symlinks, aborting promptly when `cancel` fires.
pub fn measure_path_bytes_cancellable(path: &Path, cancel: &CancelToken) -> Result<u64> {
    measure_path_bytes_inner(path, Some(cancel))
}

/// Summary of a validated user-scoped directory inspection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedDir {
    pub path: PathBuf,
    pub bytes: u64,
    pub entry_count: usize,
}

/// Outcome of inspecting a candidate user-scoped directory without following symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirInspectOutcome {
    Missing,
    Safe(InspectedDir),
    Warning(String),
}

/// Inspects a user-scoped directory (`dir`) without following symlinks, enforcing
/// [`assert_safe_user_clean_dir`] and measuring non-skipped child entries.
pub fn inspect_user_clean_dir(
    dir: &Path,
    home_dir: &Path,
    label: &str,
    skip_name: impl Fn(&OsStr) -> bool,
) -> DirInspectOutcome {
    match inspect_user_clean_dir_inner(dir, home_dir, label, skip_name, None) {
        Ok(outcome) => outcome,
        Err(_) => unreachable!("non-cancellable inspect cannot be cancelled"),
    }
}

fn open_inspectable_user_dir(
    dir: &Path,
    home_dir: &Path,
    label: &str,
) -> std::result::Result<fs::ReadDir, DirInspectOutcome> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(DirInspectOutcome::Missing),
        Err(err) => {
            return Err(DirInspectOutcome::Warning(format!(
                "Cannot inspect {label} directory {}: {err}",
                dir.display()
            )));
        }
    };

    if meta.file_type().is_symlink() {
        return Err(DirInspectOutcome::Warning(format!(
            "Skipping {label} directory {} because it is a symlink",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Err(DirInspectOutcome::Missing);
    }
    if let Err(err) = assert_safe_user_clean_dir(dir, home_dir) {
        return Err(DirInspectOutcome::Warning(format!(
            "Skipped unsafe {label} directory {}: {err}",
            dir.display()
        )));
    }

    fs::read_dir(dir).map_err(|err| {
        DirInspectOutcome::Warning(format!(
            "Cannot inspect {label} directory {}: {err}",
            dir.display()
        ))
    })
}

fn inspect_user_clean_dir_inner(
    dir: &Path,
    home_dir: &Path,
    label: &str,
    skip_name: impl Fn(&OsStr) -> bool,
    cancel: Option<&CancelToken>,
) -> Result<DirInspectOutcome> {
    check_cancel(cancel)?;
    let entries = match open_inspectable_user_dir(dir, home_dir, label) {
        Ok(rd) => rd,
        Err(outcome) => return Ok(outcome),
    };

    let mut bytes = 0u64;
    let mut entry_count = 0usize;
    for entry_res in entries {
        check_cancel(cancel)?;
        let Ok(entry) = entry_res else {
            continue;
        };
        if skip_name(&entry.file_name()) {
            continue;
        }
        entry_count += 1;
        bytes = bytes.saturating_add(measure_path_bytes_inner(&entry.path(), cancel)?);
    }

    Ok(DirInspectOutcome::Safe(InspectedDir {
        path: dir.to_path_buf(),
        bytes,
        entry_count,
    }))
}

/// Cancellable variant of [`inspect_user_clean_dir`] that returns `Err(CleanerError::Cancelled)`
/// if `cancel` is triggered while walking directory entries.
pub fn inspect_user_clean_dir_cancellable(
    dir: &Path,
    home_dir: &Path,
    label: &str,
    skip_name: impl Fn(&OsStr) -> bool,
    cancel: &CancelToken,
) -> Result<DirInspectOutcome> {
    inspect_user_clean_dir_inner(dir, home_dir, label, skip_name, Some(cancel))
}

/// Convenience wrapper around [`inspect_user_clean_dir_cancellable`] that records warnings
/// into `warnings` and returns `Ok(Some(info))` only when the directory is safe and present.
pub fn inspect_user_clean_dir_opt(
    dir: &Path,
    home_dir: &Path,
    label: &str,
    skip_name: impl Fn(&OsStr) -> bool,
    cancel: &CancelToken,
    warnings: &mut Vec<String>,
) -> Result<Option<InspectedDir>> {
    match inspect_user_clean_dir_cancellable(dir, home_dir, label, skip_name, cancel)? {
        DirInspectOutcome::Safe(info) => Ok(Some(info)),
        DirInspectOutcome::Warning(w) => {
            warnings.push(w);
            Ok(None)
        }
        DirInspectOutcome::Missing => Ok(None),
    }
}

/// Validates and canonically deduplicates existing user-cleanable directories without
/// following symlinks, emitting warnings for symlinks or unsafe paths.
pub fn resolve_safe_user_clean_dirs(
    candidates: &[PathBuf],
    home_dir: &Path,
    label: &str,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let mut resolved = Vec::new();
    let mut seen_canon = Vec::new();

    for path in candidates {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => {
                warnings.push(format!(
                    "Cannot inspect {label} path {}: {err}",
                    path.display()
                ));
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            warnings.push(format!(
                "Skipping {label} path {} because it is a symlink",
                path.display()
            ));
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        if let Err(err) = assert_safe_user_clean_dir(path, home_dir) {
            warnings.push(format!(
                "Skipped unsafe {label} path {}: {err}",
                path.display()
            ));
            continue;
        }

        let canon = canonical_or_normalized(path);
        if !seen_canon.contains(&canon) {
            seen_canon.push(canon);
            resolved.push(path.clone());
        }
    }

    resolved
}

fn measure_cache_dir_inner(
    dir: &Path,
    warnings: &mut Vec<String>,
    cancel: Option<&CancelToken>,
) -> Result<u64> {
    check_cancel(cancel)?;
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!(
                "Skipping cache directory {} because it is a symlink",
                dir.display()
            ));
            Ok(0)
        }
        Ok(meta) if meta.is_dir() => measure_path_bytes_inner(dir, cancel),
        _ => Ok(0),
    }
}

/// Measures a system package-manager cache directory without following symlinks.
pub fn measure_cache_dir(dir: &Path, warnings: &mut Vec<String>) -> u64 {
    match measure_cache_dir_inner(dir, warnings, None) {
        Ok(bytes) => bytes,
        Err(_) => unreachable!("non-cancellable cache measurement cannot be cancelled"),
    }
}

/// Cancellable variant of [`measure_cache_dir`].
pub fn measure_cache_dir_cancellable(
    dir: &Path,
    warnings: &mut Vec<String>,
    cancel: &CancelToken,
) -> Result<u64> {
    measure_cache_dir_inner(dir, warnings, Some(cancel))
}
