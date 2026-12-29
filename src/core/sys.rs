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

/// Optional device and filesystem type metadata for a mounted volume.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub device: Option<String>,
    pub fs_type: Option<String>,
}

impl VolumeInfo {
    /// Formats a concise telemetry label such as `nvme0n1p1 · BTRFS` or `APFS`.
    pub fn display_label(&self) -> Option<String> {
        match (&self.device, &self.fs_type) {
            (Some(dev), Some(fs)) => Some(format!("{dev} · {fs}")),
            (Some(dev), None) => Some(dev.clone()),
            (None, Some(fs)) => Some(fs.clone()),
            (None, None) => None,
        }
    }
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
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        CleanerError::InvalidConfig(format!("interior NUL byte in path: {}", path.display()))
    })?;

    // SAFETY: `stat` is a plain C struct zero-initialized before passing to `libc::statfs`.
    // On x86_64-darwin, `libc` links this to `statfs$INODE64` with 64-bit block counts.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated C string and `&raw mut stat` points to a valid writable `libc::statfs`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut stat) };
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
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        CleanerError::InvalidConfig(format!("interior NUL byte in path: {}", path.display()))
    })?;

    // SAFETY: `stat` is a plain C struct zero-initialized before passing to `libc::statvfs`.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated C string and `&raw mut stat` points to a valid writable `libc::statvfs`.
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &raw mut stat) };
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

/// Queries device and filesystem metadata for [`primary_disk_path`].
#[cfg(target_os = "macos")]
pub fn primary_volume_info() -> VolumeInfo {
    let path = primary_disk_path();
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return VolumeInfo::default();
    };
    // SAFETY: `libc::statfs` is a plain C struct for which an all-zero representation is valid.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated C string and `&raw mut stat` points to a valid writable `libc::statfs`.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &raw mut stat) };
    if rc != 0 {
        return VolumeInfo::default();
    }
    // SAFETY: `libc::statfs` succeeded (`rc == 0`), so the kernel populated `f_mntfromname` as a NUL-terminated C string.
    let device = unsafe { std::ffi::CStr::from_ptr(stat.f_mntfromname.as_ptr()) }
        .to_string_lossy()
        .trim()
        .strip_prefix("/dev/")
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    // SAFETY: `libc::statfs` succeeded (`rc == 0`), so the kernel populated `f_fstypename` as a NUL-terminated C string.
    let fs_type = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .trim()
        .to_ascii_uppercase();
    VolumeInfo {
        device,
        fs_type: (!fs_type.is_empty()).then_some(fs_type),
    }
}

/// Parses `/proc/mounts`-formatted lines and returns [`VolumeInfo`] for `mount_point`.
#[cfg(not(target_os = "macos"))]
pub(crate) fn parse_proc_mounts(content: &str, mount_point: &str) -> VolumeInfo {
    let mut matched = VolumeInfo::default();
    for line in content.lines() {
        let mut fields = line.split_whitespace();
        let (Some(source), Some(target), Some(fstype)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let target_unescaped = target.replace("\\040", " ");
        if target_unescaped != mount_point || fstype == "rootfs" {
            continue;
        }
        let device = if source == "none" || source.is_empty() {
            None
        } else if let Some(rest) = source.strip_prefix("/dev/") {
            Path::new(rest)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .or_else(|| Some(rest.to_string()))
        } else {
            Some(source.to_string())
        };
        let fs_upper = fstype.trim().to_ascii_uppercase();
        matched = VolumeInfo {
            device,
            fs_type: (!fs_upper.is_empty()).then_some(fs_upper),
        };
    }
    matched
}

/// Queries device and filesystem metadata for [`primary_disk_path`].
#[cfg(not(target_os = "macos"))]
pub fn primary_volume_info() -> VolumeInfo {
    let Ok(content) = std::fs::read_to_string("/proc/mounts") else {
        return VolumeInfo::default();
    };
    let mount_point = primary_disk_path().to_string_lossy();
    parse_proc_mounts(&content, &mount_point)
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

    #[test]
    fn volume_info_display_label_formats_device_and_fs() {
        assert_eq!(
            VolumeInfo {
                device: Some("nvme0n1p1".into()),
                fs_type: Some("BTRFS".into()),
            }
            .display_label()
            .as_deref(),
            Some("nvme0n1p1 · BTRFS")
        );
        assert_eq!(
            VolumeInfo {
                device: None,
                fs_type: Some("APFS".into()),
            }
            .display_label()
            .as_deref(),
            Some("APFS")
        );
        assert_eq!(VolumeInfo::default().display_label(), None);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn parse_proc_mounts_extracts_last_real_root_mount() {
        let sample = "\
rootfs / rootfs rw 0 0
/dev/nvme0n1p2 / btrfs rw,relatime,ssd,space_cache=v2 0 0
proc /proc proc rw,nosuid,nodev,noexec 0 0
/dev/nvme0n1p1 /boot vfat rw 0 0
";
        let info = parse_proc_mounts(sample, "/");
        assert_eq!(info.device.as_deref(), Some("nvme0n1p2"));
        assert_eq!(info.fs_type.as_deref(), Some("BTRFS"));

        let missing = parse_proc_mounts(sample, "/mnt/missing");
        assert_eq!(missing, VolumeInfo::default());
    }
}
