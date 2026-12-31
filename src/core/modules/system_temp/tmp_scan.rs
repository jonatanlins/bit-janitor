use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
use crate::core::format::checked_cutoff_days;
use crate::core::safety::{
    canonical_or_normalized, safe_remove_dir_all_under, safe_remove_file_under,
};
use crate::core::session::ModuleCleanSession;
use crate::core::sys::current_uid;
use crate::core::types::{CleanContext, ScanItem};
use chrono::{DateTime, Utc};
use std::fs::{self, DirEntry, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use walkdir::WalkDir;

const PROTECTED_TMP_PREFIXES: &[&str] = &[
    "systemd-private-",
    "ssh-",
    "tmux-",
    "com.apple.",
    "launch-",
    "launchd-",
];
const PROTECTED_TMP_EXACT_NAMES: &[&str] = &["TemporaryItems", "Cleanup At Startup"];

pub(super) struct TmpScanConfig<'a> {
    pub(super) uid: u32,
    pub(super) now: DateTime<Utc>,
    pub(super) cutoff: DateTime<Utc>,
    pub(super) cancel: &'a CancelToken,
}

pub(super) fn is_skipped_tmp_name(name: &str) -> bool {
    if name.starts_with('.') {
        return true;
    }
    PROTECTED_TMP_EXACT_NAMES.contains(&name)
        || PROTECTED_TMP_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// Returns the most recent of an entry's modification and status-change times.
///
/// Archive extraction and `cp -a` restore old mtimes on files that were just created, so mtime
/// alone would classify them as stale. The kernel sets ctime and user tools cannot backdate it.
fn last_activity(meta: &Metadata) -> Option<DateTime<Utc>> {
    let modified = DateTime::<Utc>::from(meta.modified().ok()?);
    let changed = DateTime::from_timestamp(meta.ctime(), u32::try_from(meta.ctime_nsec()).ok()?)?;
    Some(modified.max(changed))
}

/// Inspects a candidate temporary directory tree without following symlinks.
///
/// Returns `Ok(Some((newest_activity, total_bytes)))` only if every nested entry is owned by
/// `cfg.uid`, was last active before `cfg.cutoff`, and contains no Unix sockets or FIFOs; returns
/// `Ok(None)` if the directory appears active or unsafe to delete.
fn inspect_stale_tmp_dir(
    path: &Path,
    initial_activity: DateTime<Utc>,
    cfg: &TmpScanConfig<'_>,
) -> Result<Option<(DateTime<Utc>, u64)>> {
    let mut newest_activity = initial_activity;
    let mut total_bytes = 0u64;

    for entry_res in WalkDir::new(path).follow_links(false) {
        cfg.cancel.check()?;
        let Ok(entry) = entry_res else {
            // Unreadable nested entry -> treat directory conservatively as unsafe to remove
            return Ok(None);
        };
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            return Ok(None);
        };
        let ft = meta.file_type();
        if ft.is_socket() || ft.is_fifo() || meta.uid() != cfg.uid {
            return Ok(None);
        }
        let Some(activity) = last_activity(&meta).filter(|t| *t < cfg.cutoff) else {
            return Ok(None);
        };
        newest_activity = newest_activity.max(activity);
        if !ft.is_dir() {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }

    Ok(Some((newest_activity, total_bytes)))
}

pub(super) fn scan_tmp_dir(
    dir: &Path,
    cfg: &TmpScanConfig<'_>,
    items: &mut Vec<ScanItem>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    cfg.cancel.check()?;
    if !dir.exists() {
        return Ok(());
    }
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            warnings.push(format!("Cannot read {}: {err}", dir.display()));
            return Ok(());
        }
    };

    for entry_res in entries {
        cfg.cancel.check()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        if let Some(item) = inspect_tmp_entry(&entry, cfg)? {
            items.push(item);
        }
    }
    Ok(())
}

fn inspect_tmp_entry(entry: &DirEntry, cfg: &TmpScanConfig<'_>) -> Result<Option<ScanItem>> {
    let name = entry.file_name();
    if is_skipped_tmp_name(&name.to_string_lossy()) {
        return Ok(None);
    }

    let path = entry.path();
    let Some((last_active, size)) = inspect_stale_tmp_path(&path, cfg)? else {
        return Ok(None);
    };

    let age_days = (cfg.now - last_active).num_days().max(0);
    Ok(Some(
        ScanItem::new(
            format!("system_temp:tmp:{}", path.display()),
            format!("Stale temp item: {}", path.display()),
            format!(
                "Last changed {} ({} days old)",
                last_active.format("%Y-%m-%d"),
                age_days
            ),
            size,
        )
        .with_path(path),
    ))
}

/// Returns the last activity and size of `path` if it is a stale temp item owned by `cfg.uid`.
fn inspect_stale_tmp_path(
    path: &Path,
    cfg: &TmpScanConfig<'_>,
) -> Result<Option<(DateTime<Utc>, u64)>> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    let ft = meta.file_type();
    if (!ft.is_file() && !ft.is_dir() && !ft.is_symlink()) || meta.uid() != cfg.uid {
        return Ok(None);
    }
    let Some(activity) = last_activity(&meta).filter(|t| *t < cfg.cutoff) else {
        return Ok(None);
    };
    if ft.is_dir() {
        inspect_stale_tmp_dir(path, activity, cfg)
    } else {
        Ok(Some((activity, meta.len())))
    }
}

/// Re-checks staleness right before deletion, since cached scans can be arbitrarily old.
fn recheck_stale_size(ctx: &CleanContext, path: &Path, uid: u32) -> Result<Option<u64>> {
    let scan = &ctx.scan;
    let Some(cutoff) = checked_cutoff_days(scan.now, scan.policy.tmp_min_age_days) else {
        return Ok(None);
    };
    let cfg = TmpScanConfig {
        uid,
        now: scan.now,
        cutoff,
        cancel: &scan.cancel,
    };
    Ok(inspect_stale_tmp_path(path, &cfg)?.map(|(_, size)| size))
}

pub(super) fn clean_tmp_item(
    ctx: &CleanContext,
    item: &ScanItem,
    path: &Path,
    session: &mut ModuleCleanSession,
) {
    let Some(allowed_dir) = find_allowed_tmp_parent(path, &ctx.scan.paths.tmp_dirs) else {
        session.record_failed(
            item.id.clone(),
            item.title.clone(),
            false,
            None,
            format!(
                "Refusing to remove tmp item outside configured tmp_dirs: {}",
                path.display()
            ),
        );
        return;
    };

    let cmd = format!("rm -rf {}", path.display());
    if session.dry_run() {
        session.record_dry_run(
            item.id.clone(),
            item.title.clone(),
            item.size_bytes,
            false,
            Some(cmd),
            format!("[dry-run] Would remove {}", path.display()),
        );
        return;
    }

    remove_tmp_item_live(ctx, item, path, allowed_dir, cmd, session);
}

fn find_allowed_tmp_parent<'a>(
    path: &Path,
    tmp_dirs: &'a [std::path::PathBuf],
) -> Option<&'a Path> {
    let parent = path.parent()?;
    let canon_p = canonical_or_normalized(parent);
    tmp_dirs
        .iter()
        .find(|allowed| allowed.as_path() == parent || canonical_or_normalized(allowed) == canon_p)
        .map(std::path::PathBuf::as_path)
}

/// Removes `path` if it is still stale, returning the bytes removed or `None` if it became active.
fn remove_if_still_stale(
    ctx: &CleanContext,
    path: &Path,
    allowed_dir: &Path,
) -> Result<Option<u64>> {
    let uid = current_uid();
    let meta = fs::symlink_metadata(path).map_err(|e| CleanerError::io(path, e))?;
    if meta.uid() != uid {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "temp item is not owned by the current user".to_string(),
        });
    }
    let Some(size) = recheck_stale_size(ctx, path, uid)? else {
        return Ok(None);
    };
    if meta.is_dir() {
        safe_remove_dir_all_under(path, allowed_dir)?;
    } else {
        safe_remove_file_under(path, allowed_dir)?;
    }
    Ok(Some(size))
}

fn remove_tmp_item_live(
    ctx: &CleanContext,
    item: &ScanItem,
    path: &Path,
    allowed_dir: &Path,
    cmd: String,
    session: &mut ModuleCleanSession,
) {
    let skip_reason = match remove_if_still_stale(ctx, path, allowed_dir) {
        Ok(Some(size)) => {
            session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                size,
                false,
                Some(cmd),
                format!("Removed stale temp item: {}", path.display()),
            );
            return;
        }
        Ok(None) => "no longer stale",
        Err(CleanerError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
            "already removed"
        }
        Err(err) => {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                false,
                Some(cmd),
                err.to_string(),
            );
            return;
        }
    };
    session.log(format!(
        "Skipped temp item ({skip_reason}): {}",
        path.display()
    ));
    session.record_skipped(item.id.clone(), item.title.clone(), false, Some(cmd));
}
