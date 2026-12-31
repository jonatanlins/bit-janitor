use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};
use std::ptr::NonNull;

const DEFAULT_MAX_OPEN_OVERFLOW_DIRS: usize = 32;
const MIN_OPEN_OVERFLOW_DIRS: usize = 16;
const MAX_OPEN_OVERFLOW_DIRS: usize = 64;
const RESERVED_PROCESS_FDS: u64 = 64;
const MAX_READDIR_EINTR_RETRIES: u8 = 4;

/// Metadata extracted via `fstat` / `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryMeta {
    pub is_dir: bool,
    pub is_file: bool,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub allocated_bytes: u64,
    pub apparent_bytes: u64,
}

impl EntryMeta {
    fn from_stat(stat: &libc::stat) -> Self {
        let file_type = stat.st_mode & libc::S_IFMT;
        Self {
            is_dir: file_type == libc::S_IFDIR,
            is_file: file_type == libc::S_IFREG,
            dev: stat_dev(stat),
            ino: widen_u64(stat.st_ino),
            nlink: widen_u64(stat.st_nlink),
            allocated_bytes: u64::try_from(stat.st_blocks)
                .unwrap_or(0)
                .saturating_mul(512),
            apparent_bytes: u64::try_from(stat.st_size).unwrap_or(0),
        }
    }
}

/// Owned file descriptor anchored at an open directory (used as the scan root).
pub(crate) struct DirFd {
    fd: OwnedFd,
}

impl DirFd {
    /// Opens `path` as a read-only directory descriptor (following symlinks on the root itself).
    pub(crate) fn open_root(path: &Path) -> io::Result<Self> {
        let c_path = os_str_to_cstring(path.as_os_str())?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        // SAFETY: `c_path` is a valid NUL-terminated C string; `O_CREAT` is not set so no mode argument is read.
        let raw = unsafe { libc::open(c_path.as_ptr(), flags) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly opened, valid file descriptor owned exclusively by this `OwnedFd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self { fd })
    }

    /// Queries metadata for the open directory descriptor via `fstat(2)`.
    pub(crate) fn metadata(&self) -> io::Result<EntryMeta> {
        fstat_fd(self.fd.as_raw_fd())
    }

    /// Opens a fresh [`DirStream`] for this directory without touching the filesystem path again.
    pub(crate) fn open_self_stream(&self) -> io::Result<DirStream> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = openat_fd(self.fd.as_raw_fd(), c".", flags)?;
        DirStream::from_fd(fd)
    }

    /// Opens a descendant directory at `rel_path` relative to this root descriptor,
    /// walking component-by-component with `O_NOFOLLOW | O_DIRECTORY`.
    pub(crate) fn open_rel_nofollow(&self, rel_path: &Path) -> io::Result<DirStream> {
        let mut current: Option<OwnedFd> = None;
        for component in rel_path.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(segment) => {
                    let c_seg = os_str_to_cstring(segment)?;
                    let parent_fd = current
                        .as_ref()
                        .map_or_else(|| self.fd.as_raw_fd(), AsRawFd::as_raw_fd);
                    let next_fd = open_child_dir_fd(parent_fd, &c_seg)?;
                    current = Some(next_fd);
                }
                Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "relative directory traversal requires normal path components",
                    ));
                }
            }
        }
        match current {
            Some(fd) => DirStream::from_fd(fd),
            None => self.open_self_stream(),
        }
    }
}

/// Owned POSIX `DIR*` directory stream supporting descriptor-relative no-follow operations.
pub(crate) struct DirStream {
    dir: NonNull<libc::DIR>,
    exhausted: bool,
}

impl DirStream {
    fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let raw = fd.into_raw_fd();
        // SAFETY: `raw` is a valid open directory file descriptor whose ownership transfers to `fdopendir` on success.
        let ptr = unsafe { libc::fdopendir(raw) };
        let Some(dir) = NonNull::new(ptr) else {
            let err = io::Error::last_os_error();
            // SAFETY: `fdopendir` returned NULL so it did not take ownership of `raw`; restore `OwnedFd` to close it.
            drop(unsafe { OwnedFd::from_raw_fd(raw) });
            return Err(err);
        };
        Ok(Self {
            dir,
            exhausted: false,
        })
    }

    /// Returns the underlying directory file descriptor owned by this stream.
    pub(crate) fn fd(&self) -> RawFd {
        // SAFETY: `self.dir` is a valid open `DIR*` stream.
        unsafe { libc::dirfd(self.dir.as_ptr()) }
    }

    /// Queries metadata for this open directory stream via `fstat(2)`.
    pub(crate) fn metadata(&self) -> io::Result<EntryMeta> {
        fstat_fd(self.fd())
    }

    /// Stats a direct child entry relative to this open directory without following symlinks.
    pub(crate) fn stat_child_nofollow(&self, name: &CStr) -> io::Result<EntryMeta> {
        // SAFETY: `libc::stat` is a plain C struct for which an all-zero representation is valid.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `self.fd()` is a valid open directory descriptor, `name` is a valid NUL-terminated C string,
        // and `&raw mut stat` points to writable storage for `libc::stat`.
        let rc = unsafe {
            libc::fstatat(
                self.fd(),
                name.as_ptr(),
                &raw mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EntryMeta::from_stat(&stat))
    }

    /// Opens a direct child directory relative to this open directory without following symlinks.
    pub(crate) fn open_child_nofollow(&self, name: &CStr) -> io::Result<Self> {
        let fd = open_child_dir_fd(self.fd(), name)?;
        Self::from_fd(fd)
    }

    /// Reads the next directory entry name (skipping `.` and `..`).
    ///
    /// Error-handling policy:
    /// - Transient `EINTR` failures are retried up to `MAX_READDIR_EINTR_RETRIES` times.
    /// - Any other `readdir` error (or persistent `EINTR` beyond the retry budget) marks
    ///   the stream exhausted, yields `Some(Err(err))` once, and returns `None` on all
    ///   subsequent calls so directory scanners never loop on a stuck directory cursor.
    pub(crate) fn next_entry(&mut self) -> Option<io::Result<CString>> {
        if self.exhausted {
            return None;
        }
        let dir_ptr = self.dir.as_ptr();
        Self::poll_next_entry(&mut self.exhausted, || read_next_dirent(dir_ptr))
    }

    fn poll_next_entry(
        exhausted: &mut bool,
        mut read_raw: impl FnMut() -> Option<io::Result<CString>>,
    ) -> Option<io::Result<CString>> {
        if *exhausted {
            return None;
        }
        let mut eintr_retries = 0u8;
        loop {
            match read_raw() {
                Some(Ok(name)) => {
                    let bytes = name.to_bytes();
                    if bytes == b"." || bytes == b".." {
                        continue;
                    }
                    return Some(Ok(name));
                }
                Some(Err(err))
                    if err.kind() == io::ErrorKind::Interrupted
                        && eintr_retries < MAX_READDIR_EINTR_RETRIES =>
                {
                    eintr_retries += 1;
                }
                Some(Err(err)) => {
                    *exhausted = true;
                    return Some(Err(err));
                }
                None => {
                    *exhausted = true;
                    return None;
                }
            }
        }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: `self.dir` is a valid open `DIR*` stream owned exclusively by `self` and closed once here.
        unsafe {
            libc::closedir(self.dir.as_ptr());
        }
    }
}

/// Computes a conservative cap on simultaneous open directory descriptors during overflow traversal.
pub(crate) fn max_open_overflow_dirs() -> usize {
    // SAFETY: `libc::rlimit` is a plain C struct for which an all-zero representation is valid.
    let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `&raw mut rlim` points to valid writable storage for `libc::rlimit`.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rlim) };
    if rc != 0 {
        return DEFAULT_MAX_OPEN_OVERFLOW_DIRS;
    }
    let soft = widen_u64(rlim.rlim_cur);
    let available = soft.saturating_sub(RESERVED_PROCESS_FDS);
    usize::try_from(available)
        .unwrap_or(MAX_OPEN_OVERFLOW_DIRS)
        .clamp(MIN_OPEN_OVERFLOW_DIRS, MAX_OPEN_OVERFLOW_DIRS)
}

/// Converts a Unix `CString` entry name into its OS string representation.
pub(crate) fn cstr_to_os_str(name: &CStr) -> &OsStr {
    OsStr::from_bytes(name.to_bytes())
}

fn open_child_dir_fd(parent_fd: RawFd, name: &CStr) -> io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    openat_fd(parent_fd, name, flags)
}

fn openat_fd(parent_fd: RawFd, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: `parent_fd` is a valid open directory descriptor, `name` is a valid NUL-terminated C string,
    // and `O_CREAT` is never set so no mode argument is read.
    let raw = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a newly opened, valid file descriptor owned exclusively by this `OwnedFd`.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn fstat_fd(fd: RawFd) -> io::Result<EntryMeta> {
    // SAFETY: `libc::stat` is a plain C struct for which an all-zero representation is valid.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a valid open file descriptor and `&raw mut stat` points to writable `libc::stat` storage.
    let rc = unsafe { libc::fstat(fd, &raw mut stat) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(EntryMeta::from_stat(&stat))
}

fn os_str_to_cstring(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

fn read_next_dirent(dir: *mut libc::DIR) -> Option<io::Result<CString>> {
    clear_errno();
    // SAFETY: `dir` is a valid open `DIR*` stream owned exclusively by the caller's `&mut DirStream`.
    let entry = unsafe { libc::readdir(dir) };
    if entry.is_null() {
        let err = io::Error::last_os_error();
        return (err.raw_os_error() != Some(0)).then_some(Err(err));
    }
    // SAFETY: `entry` is non-null as returned by `readdir`; using `&raw const` avoids forming a
    // Rust reference over the full fixed-size `d_name` array when `d_reclen` is shorter.
    // POSIX guarantees `d_name` is NUL-terminated within the returned dirent.
    let c_name = unsafe {
        let name_ptr = (&raw const (*entry).d_name).cast::<libc::c_char>();
        CStr::from_ptr(name_ptr)
    };
    Some(Ok(c_name.to_owned()))
}

#[inline]
fn widen_u64(value: impl Into<u64>) -> u64 {
    value.into()
}

#[cfg(target_os = "macos")]
#[inline]
fn stat_dev(stat: &libc::stat) -> u64 {
    stat.st_dev as u64
}

#[cfg(not(target_os = "macos"))]
#[inline]
fn stat_dev(stat: &libc::stat) -> u64 {
    widen_u64(stat.st_dev)
}

#[cfg(target_os = "macos")]
fn clear_errno() {
    // SAFETY: `libc::__error` returns a valid thread-local pointer to `errno` on macOS.
    unsafe {
        *libc::__error() = 0;
    }
}

#[cfg(not(target_os = "macos"))]
fn clear_errno() {
    // SAFETY: `libc::__errno_location` returns a valid thread-local pointer to `errno` on Linux.
    unsafe {
        *libc::__errno_location() = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_next_entry_marks_stream_exhausted_after_persistent_error() {
        let calls = std::cell::Cell::new(0usize);
        let mut exhausted = false;
        let mut reader = || {
            calls.set(calls.get() + 1);
            Some(Err(io::Error::from_raw_error_eio()))
        };

        let first = DirStream::poll_next_entry(&mut exhausted, &mut reader);
        assert!(matches!(first, Some(Err(_))));
        assert!(exhausted);
        assert_eq!(calls.get(), 1);

        let second = DirStream::poll_next_entry(&mut exhausted, &mut reader);
        assert!(second.is_none());
        assert_eq!(
            calls.get(),
            1,
            "exhausted stream must not issue more readdir calls"
        );
    }

    #[test]
    fn poll_next_entry_retries_bounded_eintr_before_succeeding_or_exhausting() {
        let mut exhausted = false;
        let mut seq = vec![
            Some(Ok(CString::new(".").expect("dot"))),
            Some(Err(io::Error::from(io::ErrorKind::Interrupted))),
            Some(Err(io::Error::from(io::ErrorKind::Interrupted))),
            Some(Ok(CString::new("..").expect("dotdot"))),
            Some(Ok(CString::new("keep.txt").expect("name"))),
        ]
        .into_iter();
        let first = DirStream::poll_next_entry(&mut exhausted, || seq.next().flatten());
        assert_eq!(first.expect("entry").expect("ok").as_c_str(), c"keep.txt");
        assert!(!exhausted);

        let mut persistent_eintr_calls = 0usize;
        let err_res = DirStream::poll_next_entry(&mut exhausted, || {
            persistent_eintr_calls += 1;
            Some(Err(io::Error::from(io::ErrorKind::Interrupted)))
        });
        assert!(matches!(err_res, Some(Err(_))));
        assert!(exhausted);
        assert_eq!(
            persistent_eintr_calls,
            usize::from(MAX_READDIR_EINTR_RETRIES) + 1
        );
        assert!(DirStream::poll_next_entry(&mut exhausted, || unreachable!()).is_none());
    }

    trait IoErrorExt {
        fn from_raw_error_eio() -> Self;
    }

    impl IoErrorExt for io::Error {
        fn from_raw_error_eio() -> Self {
            Self::from_raw_os_error(libc::EIO)
        }
    }
}
