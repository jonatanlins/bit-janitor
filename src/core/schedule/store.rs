use super::model::{
    MAX_HISTORY_ENTRIES, SCHEDULE_SCHEMA_VERSION, ScheduleConfig, ScheduleHistoryEntry,
    ScheduleHistoryFile,
};
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::platform::HostPaths;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MACOS_APP_BUNDLE_DIR: &str = "io.github.jonatanlins.bit-janitor";
const MAX_TEMP_FILE_ATTEMPTS: usize = 16;
static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolved platform-specific file and directory layout for the scheduler subsystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulePaths {
    pub config_file: PathBuf,
    pub history_file: PathBuf,
    pub lock_file: PathBuf,
    pub systemd_user_dir: Option<PathBuf>,
    pub launch_agents_dir: Option<PathBuf>,
    pub log_file: PathBuf,
}

impl SchedulePaths {
    /// Resolves config, history, lock, log, and OS scheduler directories from `host_paths`.
    ///
    /// Fails loudly with [`CleanerError::InvalidConfig`] when required base directories cannot
    /// be resolved.
    pub fn resolve(platform: HostPlatform, host_paths: &HostPaths) -> Result<Self> {
        match platform {
            HostPlatform::Linux => Self::resolve_linux(host_paths),
            HostPlatform::MacOs => Self::resolve_macos(host_paths),
        }
    }

    fn resolve_linux(host_paths: &HostPaths) -> Result<Self> {
        let config_home = host_paths
            .xdg_config_home
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                CleanerError::InvalidConfig(
                    "cannot resolve Linux schedule paths: XDG_CONFIG_HOME / HOME is unavailable"
                        .to_string(),
                )
            })?;
        let state_home = (!host_paths.xdg_state_home.as_os_str().is_empty())
            .then_some(host_paths.xdg_state_home.as_path())
            .ok_or_else(|| {
                CleanerError::InvalidConfig(
                    "cannot resolve Linux schedule paths: XDG_STATE_HOME / HOME is unavailable"
                        .to_string(),
                )
            })?;

        let app_config = config_home.join("bit-janitor");
        let app_state = state_home.join("bit-janitor");
        Ok(Self {
            config_file: app_config.join("schedule.json"),
            history_file: app_state.join("schedule-history.json"),
            lock_file: app_state.join("schedule.lock"),
            systemd_user_dir: Some(config_home.join("systemd/user")),
            launch_agents_dir: None,
            log_file: app_state.join("scheduled-clean.log"),
        })
    }

    fn resolve_macos(host_paths: &HostPaths) -> Result<Self> {
        if host_paths.home_dir.as_os_str().is_empty() {
            return Err(CleanerError::InvalidConfig(
                "cannot resolve macOS schedule paths: HOME is unavailable".to_string(),
            ));
        }

        let app_support = host_paths
            .home_dir
            .join("Library/Application Support")
            .join(MACOS_APP_BUNDLE_DIR);
        let log_dir = host_paths
            .home_dir
            .join("Library/Logs")
            .join(MACOS_APP_BUNDLE_DIR);
        Ok(Self {
            config_file: app_support.join("schedule.json"),
            history_file: app_support.join("schedule-history.json"),
            lock_file: app_support.join("schedule.lock"),
            systemd_user_dir: None,
            launch_agents_dir: Some(host_paths.home_dir.join("Library/LaunchAgents")),
            log_file: log_dir.join("scheduled-clean.log"),
        })
    }

    /// Returns the advisory lock file path used to serialize schedule configuration mutations.
    ///
    /// Kept separate from `lock_file` (`schedule.lock`) so an active cleanup run never blocks
    /// config edits or disables.
    pub fn config_lock_file(&self) -> PathBuf {
        self.lock_file.with_file_name("schedule-config.lock")
    }

    /// Returns the advisory lock file path used to serialize schedule history mutations.
    ///
    /// Kept separate from `schedule.lock` and `schedule-config.lock` as a leaf lock so history
    /// appends and clears never undo each other or introduce lock-order cycles.
    pub fn history_lock_file(&self) -> PathBuf {
        self.lock_file.with_file_name("schedule-history.lock")
    }
}

fn sync_dir(dir: &Path) -> Result<()> {
    let target = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let dir_file = File::open(target).map_err(|e| CleanerError::io(target, e))?;
    dir_file.sync_all().map_err(|e| CleanerError::io(target, e))
}

fn create_dir_all_durable(dir: &Path) -> Result<()> {
    let mut missing = Vec::new();
    let mut cursor = Some(dir);
    while let Some(path) = cursor {
        if path.as_os_str().is_empty() || path.exists() {
            break;
        }
        missing.push(path.to_path_buf());
        cursor = path.parent();
    }
    fs::create_dir_all(dir).map_err(|e| CleanerError::io(dir, e))?;
    if !missing.is_empty() {
        for created in &missing {
            sync_dir(created)?;
        }
        if let Some(existing_parent) = missing.last().and_then(|p| p.parent())
            && !existing_parent.as_os_str().is_empty()
        {
            sync_dir(existing_parent)?;
        }
    }
    Ok(())
}

/// Error returned by checked atomic writes, indicating whether `rename` already replaced target.
#[derive(Debug)]
pub(crate) struct AtomicWriteError {
    pub error: CleanerError,
    pub replaced_target: bool,
}

impl AtomicWriteError {
    fn before_replace(error: CleanerError) -> Self {
        Self {
            error,
            replaced_target: false,
        }
    }

    fn after_replace(error: CleanerError) -> Self {
        Self {
            error,
            replaced_target: true,
        }
    }
}

/// Atomically writes `contents` to `path` via a unique sibling temp file + `rename`.
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    write_atomic_replacing(path, contents).map_err(|err| err.error)
}

pub(crate) fn write_atomic_replacing(
    path: &Path,
    contents: &[u8],
) -> std::result::Result<(), AtomicWriteError> {
    write_atomic_checked(path, contents, &TEMP_FILE_SEQ)
}

#[cfg(test)]
pub(crate) fn write_atomic_with_seq(
    path: &Path,
    contents: &[u8],
    seq_counter: &AtomicU64,
) -> Result<()> {
    write_atomic_checked(path, contents, seq_counter).map_err(|err| err.error)
}

pub(crate) fn write_atomic_checked(
    path: &Path,
    contents: &[u8],
    seq_counter: &AtomicU64,
) -> std::result::Result<(), AtomicWriteError> {
    let parent = path.parent().ok_or_else(|| {
        AtomicWriteError::before_replace(CleanerError::InvalidConfig(format!(
            "cannot atomically write path without parent directory: {}",
            path.display()
        )))
    })?;
    create_dir_all_durable(parent).map_err(AtomicWriteError::before_replace)?;

    let (tmp_path, mut file) =
        create_unique_temp_file(parent, ".bit-janitor-atomic", None, seq_counter)
            .map_err(AtomicWriteError::before_replace)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::before_replace(CleanerError::io(
            &tmp_path, err,
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::before_replace(CleanerError::io(
            path, err,
        )));
    }
    sync_dir(parent).map_err(AtomicWriteError::after_replace)?;
    Ok(())
}

/// Reads a file's raw bytes if present, returning `Ok(None)` on `ErrorKind::NotFound`.
pub(crate) fn read_optional_bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(CleanerError::io(path, err)),
    }
}

/// Restores `path` to its prior bytes or removes it (syncing the parent directory) when absent.
pub(crate) fn restore_optional_file(
    path: &Path,
    previous: Option<&[u8]>,
) -> std::result::Result<(), String> {
    match previous {
        Some(bytes) => write_atomic(path, bytes)
            .map_err(|err| format!("failed to restore {}: {err}", path.display())),
        None => {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(format!("failed to remove {}: {err}", path.display())),
            }
            if let Some(parent) = path.parent() {
                sync_dir(parent).map_err(|err| {
                    format!(
                        "failed to sync parent directory after removing {}: {err}",
                        path.display()
                    )
                })?;
            }
            Ok(())
        }
    }
}

/// Writes a mode-`0600` temporary file inside `dir` and returns its path.
///
/// Callers are responsible for removing the returned file once consumed.
pub(crate) fn write_private_temp_file(
    dir: &Path,
    prefix: &str,
    contents: &[u8],
) -> Result<PathBuf> {
    fs::create_dir_all(dir).map_err(|e| CleanerError::io(dir, e))?;
    let (tmp_path, mut file) = create_unique_temp_file(dir, prefix, Some(0o600), &TEMP_FILE_SEQ)?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CleanerError::io(&tmp_path, err));
    }
    Ok(tmp_path)
}

fn create_unique_temp_file(
    dir: &Path,
    prefix: &str,
    mode: Option<u32>,
    seq_counter: &AtomicU64,
) -> Result<(PathBuf, File)> {
    let mut last_path = PathBuf::new();
    for _ in 0..MAX_TEMP_FILE_ATTEMPTS {
        let tmp_path = unique_temp_path(dir, prefix, seq_counter);
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        if let Some(m) = mode {
            opts.mode(m);
        }
        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                last_path = tmp_path;
            }
            Err(err) => return Err(CleanerError::io(&tmp_path, err)),
        }
    }
    Err(CleanerError::io(
        last_path,
        std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file after retries",
        ),
    ))
}

fn unique_temp_path(dir: &Path, prefix: &str, seq_counter: &AtomicU64) -> PathBuf {
    let pid = std::process::id();
    let seq = seq_counter.fetch_add(1, Ordering::Relaxed);
    dir.join(format!("{prefix}.{pid}.{seq}.tmp"))
}

/// Loads and validates [`ScheduleConfig`] from `path`.
///
/// Returns `Ok(None)` when the file does not exist. Fails loudly on I/O errors, corrupt JSON,
/// unsupported `schema_version`, or invalid configuration fields.
pub fn load_config(path: &Path) -> Result<Option<ScheduleConfig>> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CleanerError::io(path, err)),
    };

    let mut config: ScheduleConfig = serde_json::from_str(&raw).map_err(|err| {
        CleanerError::ParseError(format!(
            "corrupt schedule config at {}: {err}",
            path.display()
        ))
    })?;
    config.normalize();
    config.validate()?;
    Ok(Some(config))
}

/// Validates and atomically writes `config` to `path` as pretty-printed JSON.
pub fn save_config(path: &Path, config: &ScheduleConfig) -> Result<()> {
    save_config_checked(path, config).map_err(|err| err.error)
}

pub(crate) fn save_config_checked(
    path: &Path,
    config: &ScheduleConfig,
) -> std::result::Result<(), AtomicWriteError> {
    config
        .validate()
        .map_err(AtomicWriteError::before_replace)?;
    let mut json = serde_json::to_string_pretty(config)
        .map_err(|err| CleanerError::SerializationError(format!("schedule config: {err}")))
        .map_err(AtomicWriteError::before_replace)?;
    json.push('\n');
    write_atomic_replacing(path, json.as_bytes())
}

/// Loads scheduled clean history entries (newest first) from `path`.
///
/// Returns `Ok(Vec::new())` when the file does not exist. Fails loudly on I/O errors,
/// corrupt JSON, or unsupported `schema_version`.
pub fn load_history(path: &Path) -> Result<Vec<ScheduleHistoryEntry>> {
    let raw = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(CleanerError::io(path, err)),
    };

    let file: ScheduleHistoryFile = serde_json::from_str(&raw).map_err(|err| {
        CleanerError::ParseError(format!(
            "corrupt schedule history at {}: {err}",
            path.display()
        ))
    })?;
    if file.schema_version != SCHEDULE_SCHEMA_VERSION {
        return Err(CleanerError::InvalidConfig(format!(
            "unsupported schedule history schema_version `{}` at {} (expected `{SCHEDULE_SCHEMA_VERSION}`)",
            file.schema_version,
            path.display()
        )));
    }
    Ok(file.entries)
}

fn history_lock_path_for(history_path: &Path) -> PathBuf {
    history_path.with_file_name("schedule-history.lock")
}

/// Prepends `entry` to the persisted history at `path`, capping to [`MAX_HISTORY_ENTRIES`].
pub fn append_history_entry(
    path: &Path,
    entry: ScheduleHistoryEntry,
) -> Result<Vec<ScheduleHistoryEntry>> {
    let _lock = acquire_history_lock(&history_lock_path_for(path))?;
    let mut entries = load_history(path)?;
    entries.insert(0, entry);
    entries.truncate(MAX_HISTORY_ENTRIES);
    write_history_file(path, &entries)?;
    Ok(entries)
}

/// Clears all persisted scheduled clean history entries at `path`.
pub fn clear_history(path: &Path) -> Result<()> {
    let _lock = acquire_history_lock(&history_lock_path_for(path))?;
    write_history_file(path, &[])
}

fn write_history_file(path: &Path, entries: &[ScheduleHistoryEntry]) -> Result<()> {
    let payload = ScheduleHistoryFile {
        schema_version: SCHEDULE_SCHEMA_VERSION,
        entries: entries.to_vec(),
    };
    let mut json = serde_json::to_string_pretty(&payload)
        .map_err(|err| CleanerError::SerializationError(format!("schedule history: {err}")))?;
    json.push('\n');
    write_atomic(path, json.as_bytes())
}

/// Locked file that is unlocked explicitly on drop.
///
/// Closing the file is not enough: a child process forked by another thread shares the open file
/// until it calls `exec`, and would keep the lock held for that time.
#[derive(Debug)]
struct LockedFile(File);

impl Drop for LockedFile {
    fn drop(&mut self) {
        // Closing the file releases the lock as well, so a failure here needs no handling.
        let _ = self.0.unlock();
    }
}

/// RAII guard holding an exclusive non-blocking advisory lock on `schedule.lock`.
#[derive(Debug)]
pub struct ScheduleRunLock {
    _file: LockedFile,
}

/// RAII guard holding an exclusive blocking advisory lock on `schedule-config.lock`.
#[derive(Debug)]
pub struct ScheduleConfigLock {
    _file: LockedFile,
}

/// RAII guard holding an exclusive blocking advisory lock on `schedule-history.lock`.
#[derive(Debug)]
pub struct ScheduleHistoryLock {
    _file: LockedFile,
}

fn open_lock_file(lock_path: &Path) -> Result<File> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| CleanerError::io(parent, e))?;
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| CleanerError::io(lock_path, e))
}

/// Acquires a non-blocking exclusive advisory lock at `lock_path` using safe [`File::try_lock`].
///
/// Returns [`CleanerError::ScheduleLocked`] immediately if another scheduled clean process holds
/// the lock.
pub fn acquire_run_lock(lock_path: &Path) -> Result<ScheduleRunLock> {
    let file = open_lock_file(lock_path)?;
    match file.try_lock() {
        Ok(()) => Ok(ScheduleRunLock {
            _file: LockedFile(file),
        }),
        Err(TryLockError::WouldBlock) => Err(CleanerError::ScheduleLocked(
            "Another scheduled clean is already running".to_string(),
        )),
        Err(TryLockError::Error(err)) => Err(CleanerError::io(lock_path, err)),
    }
}

/// Acquires a blocking exclusive advisory lock at `lock_path` using safe [`File::lock`].
///
/// Serializes schedule configuration mutations without blocking on an in-flight cleanup run's
/// `schedule.lock`.
pub fn acquire_config_lock(lock_path: &Path) -> Result<ScheduleConfigLock> {
    let file = open_lock_file(lock_path)?;
    file.lock()
        .map_err(|err| CleanerError::io(lock_path, err))?;
    Ok(ScheduleConfigLock {
        _file: LockedFile(file),
    })
}

/// Acquires a blocking exclusive advisory lock at `lock_path` using safe [`File::lock`].
///
/// Serializes history appends and clears so a concurrent clear cannot be undone by an in-flight
/// append writing back stale entries.
pub fn acquire_history_lock(lock_path: &Path) -> Result<ScheduleHistoryLock> {
    let file = open_lock_file(lock_path)?;
    file.lock()
        .map_err(|err| CleanerError::io(lock_path, err))?;
    Ok(ScheduleHistoryLock {
        _file: LockedFile(file),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_a_guard_releases_the_lock_while_a_child_still_shares_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("schedule.lock");
        let guard = acquire_run_lock(&lock_path).unwrap();
        let held_by_child = guard._file.0.try_clone().unwrap();
        drop(guard);
        acquire_run_lock(&lock_path).unwrap();
        drop(held_by_child);
    }
}
