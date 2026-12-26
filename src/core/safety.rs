use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
use crate::core::sys::current_uid;
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const FORBIDDEN_EXACT_DIRS: &[&str] = &[
    "/",
    "/nix",
    "/nix/store",
    "/nix/var",
    "/nix/var/nix",
    "/nix/var/nix/profiles",
    "/home",
    "/root",
    "/etc",
    "/usr",
    "/boot",
    "/var",
    "/var/cache",
    "/var/cache/dnf",
    "/var/cache/libdnf5",
    "/var/cache/zypp",
    "/var/lib",
    "/var/lib/systemd",
    "/var/folders",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
    // macOS system roots and canonical `/private/*` paths
    "/System",
    "/System/Library",
    "/System/Applications",
    "/System/Volumes",
    "/System/Volumes/Data",
    "/Library",
    "/Applications",
    "/Users",
    "/Volumes",
    "/cores",
    "/opt",
    "/private",
    "/private/tmp",
    "/private/var",
    "/private/var/tmp",
    "/private/var/folders",
    "/private/etc",
];

const FORBIDDEN_PREFIXES: &[(&str, &str)] = &[
    (
        "/nix/store",
        "direct deletion inside /nix/store is forbidden; use nix-collect-garbage",
    ),
    (
        "/nix/var/nix/profiles",
        "direct deletion inside /nix/var/nix/profiles is forbidden; use nix-env --delete-generations",
    ),
    (
        "/var/lib/rpm",
        "direct deletion inside /var/lib/rpm is forbidden; use dnf or rpm-ostree",
    ),
    (
        "/var/lib/dnf",
        "direct deletion inside /var/lib/dnf is forbidden; use dnf",
    ),
    (
        "/var/lib/pacman",
        "direct deletion inside /var/lib/pacman is forbidden; use pacman",
    ),
    (
        "/var/cache/pacman/pkg",
        "direct deletion inside /var/cache/pacman/pkg is forbidden; use paccache",
    ),
    (
        "/var/lib/flatpak",
        "direct deletion inside /var/lib/flatpak is forbidden; use flatpak uninstall --unused",
    ),
    (
        "/System/Library",
        "direct deletion inside macOS SIP-protected /System/Library is forbidden",
    ),
    (
        "/System/Applications",
        "direct deletion inside macOS SIP-protected /System/Applications is forbidden",
    ),
];

const PROTECTED_HOME_SUBDIRS: &[&str] = &[
    "Library",
    "Library/Caches",
    "Library/Logs",
    "Library/Application Support",
    "Library/Preferences",
    "Library/Developer",
    "Library/Developer/Xcode",
    "Desktop",
    "Documents",
    "Downloads",
];

fn normalize_lexical(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "path must be absolute".to_string(),
        });
    }

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(CleanerError::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "parent directory traversal (`..`) is not permitted".to_string(),
                });
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(_) => {
                return Err(CleanerError::UnsafePath {
                    path: path.to_path_buf(),
                    reason: "unsupported path prefix".to_string(),
                });
            }
        }
    }
    Ok(out)
}

fn component_eq(a: &Component<'_>, b: &Component<'_>, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    match (a, b) {
        (Component::Normal(sa), Component::Normal(sb)) => sa
            .to_str()
            .zip(sb.to_str())
            .map_or(sa == sb, |(x, y)| x.eq_ignore_ascii_case(y)),
        _ => a == b,
    }
}

fn path_matches_exact(path: &Path, exact: &str, case_insensitive: bool) -> bool {
    let target = Path::new(exact);
    if !case_insensitive {
        return path == target;
    }
    let mut a = path.components();
    let mut b = target.components();
    loop {
        match (a.next(), b.next()) {
            (Some(ca), Some(cb)) if component_eq(&ca, &cb, true) => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn path_matches_prefix(path: &Path, prefix: &str, case_insensitive: bool) -> bool {
    let target = Path::new(prefix);
    if !case_insensitive {
        return path.starts_with(target);
    }
    let mut a = path.components();
    for cb in target.components() {
        let Some(ca) = a.next() else {
            return false;
        };
        if !component_eq(&ca, &cb, true) {
            return false;
        }
    }
    true
}

fn paths_equal(a: &Path, b: &Path, case_insensitive: bool) -> bool {
    if !case_insensitive {
        return a == b;
    }
    let mut ca = a.components();
    let mut cb = b.components();
    loop {
        match (ca.next(), cb.next()) {
            (Some(x), Some(y)) if component_eq(&x, &y, true) => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

/// Returns `true` when `candidate` is identical to or an ancestor directory of `target`.
fn path_is_same_or_ancestor(candidate: &Path, target: &Path, case_insensitive: bool) -> bool {
    let mut cc = candidate.components();
    let mut ct = target.components();
    for c in &mut cc {
        let Some(t) = ct.next() else {
            return false;
        };
        if !component_eq(&c, &t, case_insensitive) {
            return false;
        }
    }
    true
}

/// Resolves all symlinked ancestors of `normalized` (both live and dangling) without
/// dereferencing the final symlink component itself.
fn resolve_with_canonical_ancestors(normalized: &Path, original: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;

    let Some(parent) = normalized.parent() else {
        return Ok(normalized.to_path_buf());
    };
    let Some(file_name) = normalized.file_name() else {
        return Ok(normalized.to_path_buf());
    };

    let mut queue: VecDeque<PathBuf> = VecDeque::new();
    for comp in parent.components() {
        match comp {
            Component::RootDir => queue.push_back(PathBuf::from("/")),
            Component::CurDir => {}
            Component::ParentDir => queue.push_back(PathBuf::from("..")),
            Component::Normal(part) => queue.push_back(PathBuf::from(part)),
            Component::Prefix(_) => {}
        }
    }

    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;

    while let Some(part) = queue.pop_front() {
        if part == Path::new("/") {
            resolved = PathBuf::from("/");
            continue;
        }
        if part == Path::new(".") {
            continue;
        }
        if part == Path::new("..") {
            resolved.pop();
            continue;
        }

        let next = resolved.join(&part);
        match fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(CleanerError::UnsafePath {
                        path: original.to_path_buf(),
                        reason: "exceeded maximum symlink resolution depth in parent path"
                            .to_string(),
                    });
                }
                match fs::read_link(&next) {
                    Ok(target) => {
                        let target_parts: Vec<PathBuf> = target
                            .components()
                            .filter_map(|c| match c {
                                Component::RootDir => Some(PathBuf::from("/")),
                                Component::CurDir => None,
                                Component::ParentDir => Some(PathBuf::from("..")),
                                Component::Normal(p) => Some(PathBuf::from(p)),
                                Component::Prefix(_) => None,
                            })
                            .collect();
                        for tp in target_parts.into_iter().rev() {
                            queue.push_front(tp);
                        }
                    }
                    Err(_) => {
                        resolved = next;
                    }
                }
            }
            _ => {
                resolved = next;
            }
        }
    }

    resolved.push(file_name);
    Ok(resolved)
}

pub(crate) fn check_normalized_forbidden_with_case(
    normalized: &Path,
    original: &Path,
    case_insensitive: bool,
) -> Result<()> {
    for (prefix, reason) in FORBIDDEN_PREFIXES {
        if path_matches_prefix(normalized, prefix, case_insensitive) {
            return Err(CleanerError::UnsafePath {
                path: original.to_path_buf(),
                reason: (*reason).to_string(),
            });
        }
    }

    for forbidden in FORBIDDEN_EXACT_DIRS {
        if path_matches_exact(normalized, forbidden, case_insensitive) {
            return Err(CleanerError::UnsafePath {
                path: original.to_path_buf(),
                reason: format!("direct deletion of system directory `{forbidden}` is forbidden"),
            });
        }
    }

    Ok(())
}

fn check_normalized_forbidden(normalized: &Path, original: &Path) -> Result<()> {
    check_normalized_forbidden_with_case(normalized, original, cfg!(target_os = "macos"))
}

/// Returns `fs::canonicalize(path)` when resolvable, falling back to lexical normalization.
pub fn canonical_or_normalized(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .or_else(|_| normalize_lexical(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Validates that `path` is safe for direct filesystem removal.
///
/// Rejects relative paths, `..` traversal, anything inside `/nix/store`,
/// `/nix/var/nix/profiles`, `/System/Library`, or `/System/Applications`, and
/// critical root/system directories such as `/`, `/tmp`, `/System`, or `/private/tmp`.
/// For non-symlinks, also verifies the canonical target does not resolve inside
/// protected directories.
pub fn assert_safe_direct_delete(path: &Path) -> Result<()> {
    let normalized = normalize_lexical(path)?;
    check_normalized_forbidden(&normalized, path)?;

    let resolved_ancestors = resolve_with_canonical_ancestors(&normalized, path)?;
    check_normalized_forbidden(&resolved_ancestors, path)?;

    if let Ok(meta) = fs::symlink_metadata(&normalized)
        && !meta.file_type().is_symlink()
        && let Ok(canonical) = fs::canonicalize(&normalized)
    {
        check_normalized_forbidden(&canonical, path)?;
    }

    Ok(())
}

/// Validates that `path` is safe for direct user cache cleanup, additionally forbidding `home_dir`,
/// any ancestor of `home_dir`, and protected top-level user directories (`~/Library`,
/// `~/Library/Caches`, `~/Documents`, etc.).
pub fn assert_safe_user_clean_dir(path: &Path, home_dir: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;

    let case_insensitive = cfg!(target_os = "macos");
    let normalized_path = normalize_lexical(path)?;
    let normalized_home = normalize_lexical(home_dir)?;

    if path_is_same_or_ancestor(&normalized_path, &normalized_home, case_insensitive) {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory or its ancestor is forbidden"
                .to_string(),
        });
    }

    let canon_path = fs::canonicalize(&normalized_path)
        .ok()
        .or_else(|| resolve_with_canonical_ancestors(&normalized_path, path).ok());
    let canon_home = fs::canonicalize(&normalized_home)
        .ok()
        .or_else(|| resolve_with_canonical_ancestors(&normalized_home, home_dir).ok());
    if let (Some(cp), Some(ch)) = (&canon_path, &canon_home)
        && path_is_same_or_ancestor(cp, ch, case_insensitive)
    {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory or its ancestor is forbidden"
                .to_string(),
        });
    }

    for sub in PROTECTED_HOME_SUBDIRS {
        let protected_lex = normalized_home.join(sub);
        if paths_equal(&normalized_path, &protected_lex, case_insensitive) {
            return Err(CleanerError::UnsafePath {
                path: path.to_path_buf(),
                reason: format!(
                    "direct deletion of protected user directory `~/{sub}` is forbidden"
                ),
            });
        }
        if let Some(cp) = &canon_path {
            let protected_canon = fs::canonicalize(&protected_lex)
                .ok()
                .or_else(|| canon_home.as_ref().map(|ch| ch.join(sub)));
            if let Some(pc) = protected_canon
                && paths_equal(cp, &pc, case_insensitive)
            {
                return Err(CleanerError::UnsafePath {
                    path: path.to_path_buf(),
                    reason: format!(
                        "direct deletion of protected user directory `~/{sub}` is forbidden"
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Restores owner `rwx` (`0o700`) on non-symlink directories owned by the current user inside
/// `root` so `fs::remove_dir_all` can delete read-only trees (such as Go module caches or trashed
/// `0555` directories) without following symlinks.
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

/// Safely removes a single file or symlink after verifying [`assert_safe_direct_delete`].
pub fn safe_remove_file(path: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;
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

/// Computes the total byte size of a file, symlink, or directory tree without following symlinks.
pub fn measure_path_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return meta.len();
    }
    if meta.is_dir() {
        walkdir::WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.metadata().ok())
            .filter(|m| !m.is_dir())
            .fold(0u64, |acc, m| acc.saturating_add(m.len()))
    } else {
        0
    }
}

/// Computes the total byte size of a path without following symlinks, aborting promptly when `cancel` fires.
pub fn measure_path_bytes_cancellable(path: &Path, cancel: &CancelToken) -> Result<u64> {
    cancel.check()?;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(0);
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return Ok(meta.len());
    }
    if meta.is_dir() {
        let mut total = 0u64;
        for entry_res in walkdir::WalkDir::new(path).follow_links(false) {
            cancel.check()?;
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
    let dummy_cancel = CancelToken::new();
    inspect_user_clean_dir_cancellable(dir, home_dir, label, skip_name, &dummy_cancel)
        .unwrap_or(DirInspectOutcome::Missing)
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
    cancel.check()?;
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(DirInspectOutcome::Missing),
        Err(err) => {
            return Ok(DirInspectOutcome::Warning(format!(
                "Cannot inspect {label} directory {}: {err}",
                dir.display()
            )));
        }
    };

    if meta.file_type().is_symlink() {
        return Ok(DirInspectOutcome::Warning(format!(
            "Skipping {label} directory {} because it is a symlink",
            dir.display()
        )));
    }
    if !meta.is_dir() {
        return Ok(DirInspectOutcome::Missing);
    }
    if let Err(err) = assert_safe_user_clean_dir(dir, home_dir) {
        return Ok(DirInspectOutcome::Warning(format!(
            "Skipped unsafe {label} directory {}: {err}",
            dir.display()
        )));
    }

    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            return Ok(DirInspectOutcome::Warning(format!(
                "Cannot inspect {label} directory {}: {err}",
                dir.display()
            )));
        }
    };

    let mut bytes = 0u64;
    let mut entry_count = 0usize;
    for entry_res in entries {
        cancel.check()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        let file_name = entry.file_name();
        if skip_name(&file_name) {
            continue;
        }
        entry_count += 1;
        bytes = bytes.saturating_add(measure_path_bytes_cancellable(&entry.path(), cancel)?);
    }

    Ok(DirInspectOutcome::Safe(InspectedDir {
        path: dir.to_path_buf(),
        bytes,
        entry_count,
    }))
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

/// Measures a system package-manager cache directory without following symlinks.
pub fn measure_cache_dir(dir: &Path, warnings: &mut Vec<String>) -> u64 {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!(
                "Skipping cache directory {} because it is a symlink",
                dir.display()
            ));
            0
        }
        Ok(meta) if meta.is_dir() => measure_path_bytes(dir),
        _ => 0,
    }
}

/// Cancellable variant of [`measure_cache_dir`].
pub fn measure_cache_dir_cancellable(
    dir: &Path,
    warnings: &mut Vec<String>,
    cancel: &CancelToken,
) -> Result<u64> {
    cancel.check()?;
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push(format!(
                "Skipping cache directory {} because it is a symlink",
                dir.display()
            ));
            Ok(0)
        }
        Ok(meta) if meta.is_dir() => measure_path_bytes_cancellable(dir, cancel),
        _ => Ok(0),
    }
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
    match home_dir {
        Some(home) => assert_safe_user_clean_dir(dir, home)?,
        None => assert_safe_direct_delete(dir)?,
    }

    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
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

    let mut freed = 0u64;
    let entries = fs::read_dir(dir).map_err(|e| CleanerError::io(dir, e))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| CleanerError::io(dir, e))?;
        if keep_name(&entry.file_name()) {
            continue;
        }
        let child = entry.path();
        assert_safe_direct_delete(&child)?;
        let child_meta = match fs::symlink_metadata(&child) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(CleanerError::io(&child, err)),
        };
        let child_bytes = measure_path_bytes(&child);
        let remove_res = if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
            match fs::remove_dir_all(&child) {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    make_user_owned_dirs_writable(&child);
                    match fs::remove_dir_all(&child) {
                        Ok(()) => Ok(true),
                        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
                        Err(e) => Err(CleanerError::io(&child, e)),
                    }
                }
                Err(err) => Err(CleanerError::io(&child, err)),
            }
        } else {
            match fs::remove_file(&child) {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
                Err(err) => Err(CleanerError::io(&child, err)),
            }
        };
        if remove_res? {
            freed = freed.saturating_add(child_bytes);
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_nix_store_and_system_roots() {
        assert!(matches!(
            assert_safe_direct_delete(Path::new("/nix/store/abc-pkg")),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_direct_delete(Path::new("/nix/var/nix/profiles/system-1-link")),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_direct_delete(Path::new("/tmp")),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_direct_delete(Path::new("/")),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_direct_delete(Path::new("relative/path")),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_direct_delete(Path::new("/tmp/../nix/store/abc")),
            Err(CleanerError::UnsafePath { .. })
        ));
    }

    #[test]
    fn allows_removing_result_symlink_pointing_to_nix_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link_path = dir.path().join("result");
        symlink("/nix/store/fake-hash-pkg", &link_path).expect("create symlink");
        assert_safe_direct_delete(&link_path).expect("symlink in tempdir should be safe");
        safe_remove_file(&link_path).expect("removing symlink itself must succeed");
        assert!(!link_path.exists());
        assert!(fs::symlink_metadata(&link_path).is_err());
    }

    #[test]
    fn rejects_root_dir_and_home_dir_for_cache_deletion() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let cache = home.join(".cache/custom");
        fs::create_dir_all(&cache).unwrap();

        assert!(matches!(
            assert_safe_user_clean_dir(Path::new("/root"), &home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(&home, &home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(&home.join("./"), &home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(Path::new("/nix/store/fake"), &home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(Path::new("relative/cache"), &home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(&home.join("../home"), &home),
            Err(CleanerError::UnsafePath { .. })
        ));

        let via_symlink = dir.path().join("home-link");
        symlink(&home, &via_symlink).unwrap();
        assert!(matches!(
            assert_safe_user_clean_dir(&via_symlink, &home),
            Err(CleanerError::UnsafePath { .. })
        ));

        assert_safe_user_clean_dir(&cache, &home).expect("nested cache dir should be safe");
        assert_safe_user_clean_dir(Path::new("/custom/cache/npm"), &home)
            .expect("custom absolute cache dir should be safe");
    }

    #[test]
    fn rejects_macos_system_roots_private_paths_and_sip_prefixes() {
        for forbidden in [
            "/System",
            "/System/Library",
            "/System/Library/CoreServices/Finder.app",
            "/System/Applications",
            "/System/Applications/Safari.app",
            "/System/Volumes",
            "/System/Volumes/Data",
            "/Library",
            "/Applications",
            "/Users",
            "/Volumes",
            "/cores",
            "/opt",
            "/private",
            "/private/tmp",
            "/private/var",
            "/private/var/tmp",
            "/private/var/folders",
            "/private/etc",
            "/var/folders",
        ] {
            assert!(
                matches!(
                    assert_safe_direct_delete(Path::new(forbidden)),
                    Err(CleanerError::UnsafePath { .. })
                ),
                "expected {forbidden} to be rejected"
            );
        }

        // Writable user/temp children under `/System/Volumes/Data` and `/private/tmp` remain valid
        assert_safe_direct_delete(Path::new("/System/Volumes/Data/Users/alice/.cache/uv"))
            .expect("writable child under /System/Volumes/Data must be permitted");
        assert_safe_direct_delete(Path::new("/private/tmp/stale-file"))
            .expect("child inside /private/tmp must be permitted");
    }

    #[test]
    fn case_insensitive_apfs_check_rejects_mixed_case_protected_paths() {
        for mixed in [
            "/NIX/STORE/abc-pkg",
            "/nix/Var/Nix/Profiles/system-1-link",
            "/SYSTEM/library/CoreServices",
            "/System/APPLICATIONS/Mail.app",
            "/Private/Tmp",
            "/library",
        ] {
            let p = Path::new(mixed);
            assert!(
                matches!(
                    check_normalized_forbidden_with_case(p, p, true),
                    Err(CleanerError::UnsafePath { .. })
                ),
                "expected case-insensitive APFS check to reject {mixed}"
            );
        }

        // Boundary check: `/nix/store2` must not match `/nix/store` prefix
        let store2 = Path::new("/nix/store2/item");
        assert!(check_normalized_forbidden_with_case(store2, store2, true).is_ok());
    }

    #[test]
    fn rejects_protected_user_home_subdirs_in_cache_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        for sub in PROTECTED_HOME_SUBDIRS {
            fs::create_dir_all(home.join(sub)).unwrap();
        }
        let pip_cache = home.join("Library/Caches/pip");
        let pnpm_store = home.join("Library/pnpm/store");
        fs::create_dir_all(&pip_cache).unwrap();
        fs::create_dir_all(&pnpm_store).unwrap();

        for sub in PROTECTED_HOME_SUBDIRS {
            let candidate = home.join(sub);
            assert!(
                matches!(
                    assert_safe_user_clean_dir(&candidate, &home),
                    Err(CleanerError::UnsafePath { .. })
                ),
                "expected ~/{sub} to be protected"
            );
        }

        assert_safe_user_clean_dir(&pip_cache, &home).expect("Library/Caches/pip should be safe");
        assert_safe_user_clean_dir(&pnpm_store, &home).expect("Library/pnpm/store should be safe");
    }

    #[test]
    fn rejects_distro_pkg_databases_and_allows_explicit_safe_leaves() {
        for forbidden in [
            "/var/cache",
            "/var/lib/systemd",
            "/var/cache/dnf",
            "/var/cache/libdnf5",
            "/var/cache/zypp",
            "/var/lib/rpm",
            "/var/lib/rpm/rpmdb.sqlite",
            "/var/lib/dnf",
            "/var/lib/dnf/history.sqlite",
            "/var/lib/pacman",
            "/var/lib/pacman/local",
            "/var/cache/pacman/pkg",
            "/var/cache/pacman/pkg/linux-6.12.tar.zst",
            "/var/lib/flatpak",
            "/var/lib/flatpak/repo",
        ] {
            assert!(
                matches!(
                    assert_safe_direct_delete(Path::new(forbidden)),
                    Err(CleanerError::UnsafePath { .. })
                ),
                "expected {forbidden} to be rejected"
            );
        }

        // Legitimate safe leaf directories remain permitted
        assert_safe_direct_delete(Path::new("/var/lib/systemd/coredump"))
            .expect("systemd coredump directory should be allowed");

        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        fs::create_dir_all(home.join("Library/Logs/Homebrew")).unwrap();
        fs::create_dir_all(home.join("Library/Developer/Xcode/DerivedData")).unwrap();
        assert_safe_user_clean_dir(&home.join("Library/Logs/Homebrew"), &home)
            .expect("explicit Library/Logs/Homebrew should be allowed");
        assert_safe_user_clean_dir(&home.join("Library/Developer/Xcode/DerivedData"), &home)
            .expect("explicit DerivedData should be allowed");
    }

    #[test]
    fn resolves_inspects_and_clears_filtered_user_dirs_safely() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let home = root.join("home");
        let target = home.join(".cache/aur");
        let external = root.join("external");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&external).unwrap();
        fs::write(target.join("pkg.tar.zst"), vec![0u8; 512]).unwrap();
        fs::write(target.join("vcs.json"), b"{}").unwrap();
        fs::write(external.join("keep.txt"), b"safe").unwrap();

        let sym_link = home.join(".cache/aur-sym");
        symlink(&external, &sym_link).unwrap();
        let broken_link = home.join(".cache/broken-sym");
        symlink(root.join("missing-target"), &broken_link).unwrap();

        // inspect_user_clean_dir skips preserved entry, warns on symlink, and rejects protected dir
        match inspect_user_clean_dir(&target, &home, "AUR cache", |n| n == "vcs.json") {
            DirInspectOutcome::Safe(info) => {
                assert_eq!(info.bytes, 512);
                assert_eq!(info.entry_count, 1);
            }
            other => panic!("expected Safe outcome, got {other:?}"),
        }
        assert!(matches!(
            inspect_user_clean_dir(&sym_link, &home, "AUR cache", |_| false),
            DirInspectOutcome::Warning(w) if w.contains("symlink")
        ));
        assert!(matches!(
            inspect_user_clean_dir(&home, &home, "home", |_| false),
            DirInspectOutcome::Warning(w) if w.contains("unsafe")
        ));

        // resolve_safe_user_clean_dirs deduplicates canonical equivalents and rejects symlinks
        let mut warnings = Vec::new();
        let resolved = resolve_safe_user_clean_dirs(
            &[
                target.clone(),
                target.join("."),
                sym_link.clone(),
                broken_link.clone(),
                home.clone(),
            ],
            &home,
            "cache",
            &mut warnings,
        );
        assert_eq!(resolved, vec![target.clone()]);
        assert_eq!(warnings.len(), 3);

        // safe_remove_dir_contents_filtered rejects symlinks (even broken) and preserves kept files
        assert!(matches!(
            safe_remove_dir_contents_filtered(&broken_link, Some(&home), |_| false),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            safe_remove_user_dir_contents(&home, &home),
            Err(CleanerError::UnsafePath { .. })
        ));

        let freed =
            safe_remove_dir_contents_filtered(&target, Some(&home), |n| n == "vcs.json").unwrap();
        assert_eq!(freed, 512);
        assert!(target.join("vcs.json").exists());
        assert!(!target.join("pkg.tar.zst").exists());
        assert!(external.join("keep.txt").exists());
    }

    #[test]
    fn measure_path_bytes_cancellable_aborts_when_cancelled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("blob.bin");
        fs::write(&file, vec![0u8; 64]).unwrap();

        let token = CancelToken::new();
        assert_eq!(
            measure_path_bytes_cancellable(dir.path(), &token).expect("measure"),
            64
        );

        token.cancel();
        assert!(matches!(
            measure_path_bytes_cancellable(dir.path(), &token),
            Err(CleanerError::Cancelled)
        ));
        assert!(matches!(
            inspect_user_clean_dir_cancellable(dir.path(), dir.path(), "test", |_| false, &token),
            Err(CleanerError::Cancelled)
        ));
        let mut warnings = Vec::new();
        assert!(matches!(
            measure_cache_dir_cancellable(dir.path(), &mut warnings, &token),
            Err(CleanerError::Cancelled)
        ));
    }

    #[test]
    fn rejects_home_directory_ancestor_such_as_silverblue_var_home() {
        let dir = tempfile::tempdir().expect("tempdir");
        let var_home = dir.path().join("var/home");
        let alice_home = var_home.join("alice");
        fs::create_dir_all(&alice_home).unwrap();

        assert!(matches!(
            assert_safe_user_clean_dir(&var_home, &alice_home),
            Err(CleanerError::UnsafePath { .. })
        ));
        assert!(matches!(
            assert_safe_user_clean_dir(dir.path(), &alice_home),
            Err(CleanerError::UnsafePath { .. })
        ));

        let safe_cache = alice_home.join(".cache/uv");
        fs::create_dir_all(&safe_cache).unwrap();
        assert_safe_user_clean_dir(&safe_cache, &alice_home).expect("nested cache must be allowed");
    }

    #[test]
    fn rejects_symlink_inside_symlinked_ancestor_pointing_to_forbidden_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Absolute symlink ancestor (works whether `/nix/store` exists on host or is dangling)
        let store_link = dir.path().join("link-to-store");
        symlink("/nix/store", &store_link).unwrap();
        let nested_candidate = store_link.join("fake-hash-pkg");
        assert!(matches!(
            assert_safe_direct_delete(&nested_candidate),
            Err(CleanerError::UnsafePath { .. })
        ));

        // Relative symlink ancestor traversing up to a forbidden prefix
        // (`/System/Library` is non-symlinked and forbidden on both Linux and macOS)
        let rel_link = dir.path().join("rel-to-sip");
        symlink(
            "../../../../../../../../../../../../System/Library",
            &rel_link,
        )
        .unwrap();
        assert!(matches!(
            assert_safe_direct_delete(&rel_link.join("CoreServices")),
            Err(CleanerError::UnsafePath { .. })
        ));

        // Direct GC-root symlink inside a safe directory pointing to /nix/store must still be allowed
        let gc_root = dir.path().join("result");
        symlink("/nix/store/fake-hash-pkg", &gc_root).unwrap();
        assert_safe_direct_delete(&gc_root).expect("safe GC root symlink must remain removable");

        // Symlink loop in ancestor must be rejected loudly
        let loop_a = dir.path().join("loop-a");
        let loop_b = dir.path().join("loop-b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert!(matches!(
            assert_safe_direct_delete(&loop_a.join("child")),
            Err(CleanerError::UnsafePath { .. })
        ));
    }

    #[test]
    fn removes_read_only_user_owned_cache_dirs_without_following_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let outside = dir.path().join("outside");
        let go_mod = home.join("go/pkg/mod/cache/download/example.com/pkg");
        fs::create_dir_all(&go_mod).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_file = outside.join("keep.txt");
        fs::write(&outside_file, b"important").unwrap();
        let ro_file = go_mod.join("v1.0.0.zip");
        fs::write(&ro_file, vec![0u8; 256]).unwrap();
        symlink(&outside, go_mod.join("sym-outside")).unwrap();

        // Simulate Go's read-only 0444 file and 0555 directory permissions
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&go_mod, fs::Permissions::from_mode(0o555)).unwrap();

        let cache_root = home.join("go/pkg/mod/cache");
        let freed = safe_remove_user_dir_contents(&cache_root, &home)
            .expect("should delete read-only user-owned directories cleanly");
        assert!(freed >= 256);
        assert!(!go_mod.exists());
        assert!(outside_file.exists());
    }
}
