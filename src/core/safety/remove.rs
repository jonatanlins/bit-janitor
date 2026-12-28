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

fn remove_validated_child(child: &Path, parent_dir: &Path) -> Result<u64> {
    assert_safe_direct_delete_under(child, parent_dir)?;
    let child_meta = match fs::symlink_metadata(child) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(CleanerError::io(child, err)),
    };
    let child_bytes = measure_path_bytes(child);
    let removed = if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
        remove_dir_tree_ignoring_missing(child)?
    } else {
        match fs::remove_file(child) {
            Ok(()) => true,
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => return Err(CleanerError::io(child, err)),
        }
    };
    Ok(if removed { child_bytes } else { 0 })
}

/// Removes child entries inside `dir` (preserving `dir` itself and any entry matching `keep_name`).
///
/// When `home_dir` is `Some`, enforces [`assert_safe_user_clean_dir`]; otherwise enforces
/// [`assert_safe_direct_delete`]. Refuses symlinked roots without following them.
pub fn safe_remove_dir_contents_filtered(
    dir: &Path,
    home_dir: Option<&Path>,
    keep_name: impl Fn(&OsStr) -> bool,
) -> Result<u64> {
    if !validate_removable_dir(dir, home_dir)? {
        return Ok(0);
    }

    let mut freed = 0u64;
    let entries = fs::read_dir(dir).map_err(|e| CleanerError::io(dir, e))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| CleanerError::io(dir, e))?;
        if keep_name(&entry.file_name()) {
            continue;
        }
        freed = freed.saturating_add(remove_validated_child(&entry.path(), dir)?);
    }

    Ok(freed)
}

/// Removes all child entries inside `dir` (preserving `dir` itself) after validating safety.
///
/// Returns the total bytes removed.
pub fn safe_remove_dir_contents(dir: &Path) -> Result<u64> {
    safe_remove_dir_contents_filtered(dir, None, |_| false)
}

/// Removes all child entries inside a user-cleanable directory `dir`, enforcing
/// [`assert_safe_user_clean_dir`] against `home_dir`.
pub fn safe_remove_user_dir_contents(dir: &Path, home_dir: &Path) -> Result<u64> {
    safe_remove_dir_contents_filtered(dir, Some(home_dir), |_| false)
}
