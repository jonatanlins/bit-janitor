use super::inspect::measure_path_bytes;
use super::validate::{
    assert_safe_direct_delete, assert_safe_direct_delete_under, assert_safe_user_clean_dir,
};
use crate::core::error::{CleanerError, Result};
#[cfg(unix)]
use crate::core::sys::current_uid;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

/// Restores owner `rwx` (`0o700`) on non-symlink directories owned by the current user inside
/// `root` so `fs::remove_dir_all` can delete read-only trees (such as Go module caches or trashed
/// `0555` directories) without following symlinks.
#[cfg(unix)]
fn make_user_owned_dirs_writable(root: &Path) {
    let uid = current_uid();
    for entry_res in walkdir::WalkDir::new(root).follow_links(false) {
        let Ok(entry) = entry_res else {
            continue;
        };
        let entry_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(entry_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != uid {
            continue;
        }
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(entry_path, fs::Permissions::from_mode(mode | 0o700));
        }
    }
}

#[cfg(not(unix))]
fn make_user_owned_dirs_writable(_root: &Path) {}

/// Safely removes a single file or symlink after verifying [`assert_safe_direct_delete`].
pub fn safe_remove_file(path: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;
    fs::remove_file(path).map_err(|e| CleanerError::io(path, e))
}

/// Safely removes a single file or symlink after verifying [`assert_safe_direct_delete_under`].
pub fn safe_remove_file_under(path: &Path, allowed_base: &Path) -> Result<()> {
    assert_safe_direct_delete_under(path, allowed_base)?;
    fs::remove_file(path).map_err(|e| CleanerError::io(path, e))
}

/// Safely removes a directory tree after verifying [`assert_safe_direct_delete`], handling
/// read-only user-owned directories (e.g. Go module caches) without following symlinks.
pub fn safe_remove_dir_all(path: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            make_user_owned_dirs_writable(path);
            fs::remove_dir_all(path).map_err(|e| CleanerError::io(path, e))
        }
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

/// Safely removes a directory tree after verifying [`assert_safe_direct_delete_under`], handling
/// read-only user-owned directories without following symlinks.
pub fn safe_remove_dir_all_under(path: &Path, allowed_base: &Path) -> Result<()> {
    assert_safe_direct_delete_under(path, allowed_base)?;
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            make_user_owned_dirs_writable(path);
            fs::remove_dir_all(path).map_err(|e| CleanerError::io(path, e))
        }
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

fn validate_removable_dir(dir: &Path, home_dir: Option<&Path>) -> Result<bool> {
    match home_dir {
        Some(home) => assert_safe_user_clean_dir(dir, home)?,
        None => assert_safe_direct_delete(dir)?,
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(CleanerError::io(dir, err)),
    };
    if meta.file_type().is_symlink() {
        return Err(CleanerError::UnsafePath {
            path: dir.to_path_buf(),
            reason: "refusing to clear contents through a symlink directory".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(CleanerError::UnsafePath {
            path: dir.to_path_buf(),
            reason: "target is not a directory".to_string(),
        });
    }
    Ok(true)
}

fn remove_dir_tree_ignoring_missing(path: &Path) -> Result<bool> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            make_user_owned_dirs_writable(path);
            match fs::remove_dir_all(path) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                Err(e) => Err(CleanerError::io(path, e)),
            }
        }
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

/// Outcome of a best-effort directory clear: the bytes freed plus every entry that could not be
/// removed. A non-empty `failures` list means the clear was only partially successful.
#[derive(Debug, Default)]
#[must_use = "failed entries must be reported"]
pub struct RemovalOutcome {
    pub freed_bytes: u64,
    pub failures: Vec<CleanerError>,
}

impl RemovalOutcome {
    /// Merges another removal result, recording a rejected or unreadable root as a failure.
    pub fn absorb(&mut self, other: Result<Self>) {
        match other {
            Ok(other) => {
                self.freed_bytes = self.freed_bytes.saturating_add(other.freed_bytes);
                self.failures.extend(other.failures);
            }
            Err(err) => self.failures.push(err),
        }
    }

    /// Returns a bounded, human-readable summary of `failures`, or `None` if all entries were removed.
    pub fn failure_summary(&self) -> Option<String> {
        const MAX_SHOWN: usize = 3;
        if self.failures.is_empty() {
            return None;
        }
        let shown: Vec<String> = self
            .failures
            .iter()
            .take(MAX_SHOWN)
            .map(ToString::to_string)
            .collect();
        let mut summary = shown.join("; ");
        if self.failures.len() > MAX_SHOWN {
            summary.push_str(&format!(
                "; and {} more entries could not be removed",
                self.failures.len() - MAX_SHOWN
            ));
        }
        Some(summary)
    }
}

/// Removes `child`, which must resolve strictly inside `root`, the directory being cleared.
fn remove_validated_child(child: &Path, root: &Path) -> Result<RemovalOutcome> {
    assert_safe_direct_delete_under(child, root)?;
    let child_meta = match fs::symlink_metadata(child) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(RemovalOutcome::default()),
        Err(err) => return Err(CleanerError::io(child, err)),
    };
    let child_bytes = measure_path_bytes(child);
    if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
        return remove_child_dir(child, root, child_bytes);
    }
    let freed_bytes = match fs::remove_file(child) {
        Ok(()) => child_bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => 0,
        Err(err) => return Err(CleanerError::io(child, err)),
    };
    Ok(RemovalOutcome {
        freed_bytes,
        failures: Vec::new(),
    })
}

/// Removes the directory tree `child`. `fs::remove_dir_all` stops at the first entry it cannot
/// delete, so on failure this descends to remove every remaining sibling that can be deleted.
fn remove_child_dir(child: &Path, root: &Path, child_bytes: u64) -> Result<RemovalOutcome> {
    let mut outcome = RemovalOutcome::default();
    match remove_dir_tree_ignoring_missing(child) {
        Ok(removed) => {
            outcome.freed_bytes = if removed { child_bytes } else { 0 };
            return Ok(outcome);
        }
        Err(_) => {
            // The descent below reports the specific entries that remain undeletable.
            outcome.freed_bytes = child_bytes.saturating_sub(measure_path_bytes(child));
        }
    }

    outcome.absorb(remove_children(child, root, &|_| false));
    if outcome.failures.is_empty() {
        match fs::remove_dir(child) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => outcome.failures.push(CleanerError::io(child, err)),
        }
    }
    Ok(outcome)
}

/// Removes the entries of `dir`, which is `root` or a directory below it. Entries are checked
/// against `root` rather than `dir` so that a directory replaced by a symlink mid-clear cannot
/// redirect removals outside the tree.
pub(super) fn remove_children(
    dir: &Path,
    root: &Path,
    keep_name: &dyn Fn(&OsStr) -> bool,
) -> Result<RemovalOutcome> {
    let mut outcome = RemovalOutcome::default();
    let entries = fs::read_dir(dir).map_err(|e| CleanerError::io(dir, e))?;
    for entry_res in entries {
        match entry_res {
            Ok(entry) if keep_name(&entry.file_name()) => {}
            Ok(entry) => outcome.absorb(remove_validated_child(&entry.path(), root)),
            Err(err) => outcome.failures.push(CleanerError::io(dir, err)),
        }
    }
    Ok(outcome)
}

/// Removes child entries inside `dir` (preserving `dir` itself and any entry matching `keep_name`).
///
/// When `home_dir` is `Some`, enforces [`assert_safe_user_clean_dir`]; otherwise enforces
/// [`assert_safe_direct_delete`]. Refuses symlinked roots without following them.
///
/// Returns `Err` only when `dir` itself is rejected or unreadable. Entries that cannot be removed
/// are collected in [`RemovalOutcome::failures`] without stopping the remaining removals.
pub fn safe_remove_dir_contents_filtered(
    dir: &Path,
    home_dir: Option<&Path>,
    keep_name: impl Fn(&OsStr) -> bool,
) -> Result<RemovalOutcome> {
    if !validate_removable_dir(dir, home_dir)? {
        return Ok(RemovalOutcome::default());
    }
    remove_children(dir, dir, &keep_name)
}

/// Removes all child entries inside a user-cleanable directory `dir`, enforcing
/// [`assert_safe_user_clean_dir`] against `home_dir`.
pub fn safe_remove_user_dir_contents(dir: &Path, home_dir: &Path) -> Result<RemovalOutcome> {
    safe_remove_dir_contents_filtered(dir, Some(home_dir), |_| false)
}
