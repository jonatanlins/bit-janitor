use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{
    canonical_or_normalized, safe_remove_dir_all_under, safe_remove_file_under,
};
use crate::core::session::ModuleCleanSession;
use crate::core::sys::current_uid;
use crate::core::types::{CleanContext, ScanItem};
use chrono::{DateTime, Utc};
use std::fs::{self, DirEntry};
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

/// Inspects a candidate temporary directory tree without following symlinks.
///
/// Returns `Ok(Some((newest_mtime, total_bytes)))` only if every nested entry is owned by
/// `cfg.uid`, is older than `cfg.cutoff`, and contains no Unix sockets or FIFOs; returns
/// `Ok(None)` if the directory appears active or unsafe to delete.
fn inspect_stale_tmp_dir(
    path: &Path,
    initial_mtime: DateTime<Utc>,
    cfg: &TmpScanConfig<'_>,
) -> Result<Option<(DateTime<Utc>, u64)>> {
    let mut newest_mtime = initial_mtime;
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
        let Ok(modified) = meta.modified() else {
            return Ok(None);
        };
        let mtime = DateTime::<Utc>::from(modified);
        if mtime >= cfg.cutoff {
            return Ok(None);
        }
        if mtime > newest_mtime {
            newest_mtime = mtime;
        }
        if !ft.is_dir() {
            total_bytes = total_bytes.saturating_add(meta.len());
        }
    }

    Ok(Some((newest_mtime, total_bytes)))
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
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(None);
    };
    let ft = meta.file_type();
    if (!ft.is_file() && !ft.is_dir() && !ft.is_symlink()) || meta.uid() != cfg.uid {
        return Ok(None);
    }

    let Ok(modified) = meta.modified() else {
        return Ok(None);
    };
    let mtime = DateTime::<Utc>::from(modified);
    if mtime >= cfg.cutoff {
        return Ok(None);
    }

    let (effective_mtime, size) = if ft.is_dir() && !ft.is_symlink() {
        let Some(result) = inspect_stale_tmp_dir(&path, mtime, cfg)? else {
            return Ok(None);
        };
        result
    } else {
        (mtime, meta.len())
    };

    let age_days = (cfg.now - effective_mtime).num_days().max(0);
    Ok(Some(
        ScanItem::new(
            format!("system_temp:tmp:{}", path.display()),
            format!("Stale temp item: {}", path.display()),
            format!(
                "Modified {} ({} days old)",
                effective_mtime.format("%Y-%m-%d"),
                age_days
            ),
            size,
        )
        .with_path(path),
    ))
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

    remove_tmp_item_live(item, path, allowed_dir, &cmd, session);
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

fn remove_tmp_item_live(
    item: &ScanItem,
    path: &Path,
    allowed_dir: &Path,
    cmd: &str,
    session: &mut ModuleCleanSession,
) {
    let uid = current_uid();
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            session.log(format!(
                "Skipped temp item (already removed): {}",
                path.display()
            ));
            session.record_skipped(item.id.clone(), item.title.clone(), false, Some(cmd.into()));
            return;
        }
        Err(e) => {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                false,
                Some(cmd.into()),
                CleanerError::io(path, e).to_string(),
            );
            return;
        }
    };

    if meta.uid() != uid {
        session.record_failed(
            item.id.clone(),
            item.title.clone(),
            false,
            Some(cmd.into()),
            format!(
                "Refusing to remove temp item not owned by current user: {}",
                path.display()
            ),
        );
        return;
    }

    let res = if meta.is_dir() && !meta.file_type().is_symlink() {
        safe_remove_dir_all_under(path, allowed_dir)
    } else {
        safe_remove_file_under(path, allowed_dir)
    };
    record_tmp_remove_result(item, path, res, session);
}

fn record_tmp_remove_result(
    item: &ScanItem,
    path: &Path,
    res: Result<()>,
    session: &mut ModuleCleanSession,
) {
    let cmd = format!("rm -rf {}", path.display());
    match res {
        Ok(()) => session.record_cleaned(
            item.id.clone(),
            item.title.clone(),
            item.size_bytes,
            false,
            Some(cmd),
            format!("Removed stale temp item: {}", path.display()),
        ),
        Err(CleanerError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
            session.log(format!(
                "Skipped temp item (already removed): {}",
                path.display()
            ));
            session.record_skipped(item.id.clone(), item.title.clone(), false, Some(cmd));
        }
        Err(err) => session.record_failed(
            item.id.clone(),
            item.title.clone(),
            false,
            Some(cmd),
            err.to_string(),
        ),
    }
}
