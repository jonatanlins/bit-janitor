use crate::core::error::{CleanerError, Result};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Returns `true` if the current process effective UID is `0` (`root`).
pub fn is_running_as_root() -> bool {
    current_uid() == 0
}

/// Returns the current process effective UID.
pub fn current_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot cause memory unsafety.
    unsafe { libc::geteuid() }
}

/// Returns `true` if standard input is attached to an interactive terminal (TTY).
pub fn stdin_is_tty() -> bool {
    // SAFETY: `isatty` has no memory-safety preconditions.
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

/// Filesystem capacity and usage metrics for a mount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
}

impl DiskUsage {
    /// Returns used space ratio in `[0.0, 1.0]`.
    pub fn used_ratio(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0) as f32
        }
    }

    /// Returns used space percentage in `[0.0, 100.0]`.
    pub fn used_percent(&self) -> f32 {
        self.used_ratio() * 100.0
    }
}

#[cfg(not(target_os = "macos"))]
#[inline]
fn widen_u64(value: impl Into<u64>) -> u64 {
    value.into()
}

/// Queries filesystem usage for `path`.
///
/// On macOS, uses 64-bit `statfs(2)` (`statfs$INODE64` on x86_64) to avoid
/// `statvfs`'s 32-bit `fsblkcnt_t` truncation. This intentionally reports
/// conservative POSIX/APFS non-purgeable space matching `df`, rather than
/// counting purgeable snapshots/OS caches as free space.
#[cfg(target_os = "macos")]
pub fn disk_usage(path: &Path) -> Result<DiskUsage> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CleanerError::InvalidConfig(format!("interior NUL byte in path: {path:?}")))?;

    // SAFETY: `stat` is a plain C struct zero-initialized before passing to `libc::statfs`.
    // On x86_64-darwin, `libc` links this to `statfs$INODE64` with 64-bit block counts.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(CleanerError::io(path, std::io::Error::last_os_error()));
    }

    let block_size = u64::from(stat.f_bsize);
    let total_bytes = stat.f_blocks.saturating_mul(block_size);
    let available_bytes = stat.f_bavail.saturating_mul(block_size);
    let free_bytes = stat.f_bfree.saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    Ok(DiskUsage {
        total_bytes,
        available_bytes,
        used_bytes,
    })
}

/// Queries filesystem usage for `path` via `statvfs(2)`.
#[cfg(not(target_os = "macos"))]
pub fn disk_usage(path: &Path) -> Result<DiskUsage> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| CleanerError::InvalidConfig(format!("interior NUL byte in path: {path:?}")))?;

    // SAFETY: `stat` is a plain C struct zero-initialized before passing to `libc::statvfs`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(CleanerError::io(path, std::io::Error::last_os_error()));
    }

    let frsize = widen_u64(stat.f_frsize);
    let block_size = if frsize > 0 {
        frsize
    } else {
        widen_u64(stat.f_bsize)
    };
    let total_bytes = widen_u64(stat.f_blocks).saturating_mul(block_size);
    let available_bytes = widen_u64(stat.f_bavail).saturating_mul(block_size);
    let free_bytes = widen_u64(stat.f_bfree).saturating_mul(block_size);
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    Ok(DiskUsage {
        total_bytes,
        available_bytes,
        used_bytes,
    })
}

/// Returns the primary filesystem path representing user-writable system storage.
///
/// On macOS, prefers `/System/Volumes/Data` (the writable APFS Data volume where
/// user data, caches, and `/nix` reside) and falls back to `/` if absent.
pub fn primary_disk_path() -> &'static Path {
    #[cfg(target_os = "macos")]
    {
        let apfs_data = Path::new("/System/Volumes/Data");
        if apfs_data.exists() {
            return apfs_data;
        }
    }
    Path::new("/")
}

/// Returns the human-readable label matching [`primary_disk_path`].
pub fn primary_disk_label() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/System/Volumes/Data").exists() {
            return "Data Volume (/System/Volumes/Data)";
        }
    }
    "Root Filesystem (/)"
}

/// Queries disk usage for [`primary_disk_path`].
pub fn primary_disk_usage() -> Result<DiskUsage> {
    disk_usage(primary_disk_path())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_filesystem_usage_returns_nonzero_total() {
        let usage = disk_usage(Path::new("/")).expect("statvfs/statfs on / should succeed");
        assert!(usage.total_bytes > 0);
        assert!((0.0..=100.0).contains(&usage.used_percent()));
    }

    #[test]
    fn primary_disk_usage_returns_nonzero_total() {
        let usage = primary_disk_usage().expect("primary_disk_usage should succeed");
        assert!(usage.total_bytes > 0);
        assert!((0.0..=100.0).contains(&usage.used_percent()));
        assert!(!primary_disk_label().is_empty());
    }
}
