use super::policy::{
    PROTECTED_HOME_SUBDIRS, check_normalized_forbidden, normalize_lexical,
    path_is_same_or_ancestor, paths_equal,
};
use crate::core::error::{CleanerError, Result};
use std::collections::VecDeque;
use std::fs;
use std::path::{Component, Path, PathBuf};

fn path_components_as_parts(path: &Path) -> Vec<PathBuf> {
    path.components()
        .filter_map(|comp| match comp {
            Component::RootDir => Some(PathBuf::from("/")),
            Component::CurDir => None,
            Component::ParentDir => Some(PathBuf::from("..")),
            Component::Normal(part) => Some(PathBuf::from(part)),
            Component::Prefix(_) => None,
        })
        .collect()
}

fn expand_symlink_hop(
    next: &Path,
    original: &Path,
    hops: &mut usize,
    queue: &mut VecDeque<PathBuf>,
) -> Result<bool> {
    const MAX_SYMLINK_HOPS: usize = 40;
    *hops += 1;
    if *hops > MAX_SYMLINK_HOPS {
        return Err(CleanerError::UnsafePath {
            path: original.to_path_buf(),
            reason: "exceeded maximum symlink resolution depth in parent path".to_string(),
        });
    }
    let Ok(target) = fs::read_link(next) else {
        return Ok(false);
    };
    for part in path_components_as_parts(&target).into_iter().rev() {
        queue.push_front(part);
    }
    Ok(true)
}

/// Resolves all symlinked ancestors of `normalized` (both live and dangling) without
/// dereferencing the final symlink component itself.
fn resolve_with_canonical_ancestors(normalized: &Path, original: &Path) -> Result<PathBuf> {
    let (Some(parent), Some(file_name)) = (normalized.parent(), normalized.file_name()) else {
        return Ok(normalized.to_path_buf());
    };

    let mut queue: VecDeque<PathBuf> = path_components_as_parts(parent).into();
    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;

    while let Some(part) = queue.pop_front() {
        if part == Path::new("/") {
            resolved = PathBuf::from("/");
            continue;
        }
        if part == Path::new("..") {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&part);
        let is_symlink =
            fs::symlink_metadata(&next).is_ok_and(|meta| meta.file_type().is_symlink());
        if !is_symlink || !expand_symlink_hop(&next, original, &mut hops, &mut queue)? {
            resolved = next;
        }
    }

    resolved.push(file_name);
    Ok(resolved)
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
/// `/nix/var/nix/profiles`, `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`,
/// `/System/Library`, or `/System/Applications`, and critical root/system directories
/// such as `/`, `/tmp`, `/System`, or `/private/tmp`.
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

/// Validates that `path` passes [`assert_safe_direct_delete`] AND is strictly contained within
/// `allowed_base` (rejecting `allowed_base` itself, parents, siblings, and symlink escapes).
pub fn assert_safe_direct_delete_under(path: &Path, allowed_base: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;

    let case_insensitive = cfg!(target_os = "macos");
    let norm_path = normalize_lexical(path)?;
    let norm_base = normalize_lexical(allowed_base)?;

    let lexically_under = path_is_same_or_ancestor(&norm_base, &norm_path, case_insensitive)
        && !paths_equal(&norm_base, &norm_path, case_insensitive);
    if !lexically_under {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: format!(
                "path must be strictly inside allowed directory `{}`",
                allowed_base.display()
            ),
        });
    }

    let resolved_path = resolve_with_canonical_ancestors(&norm_path, path)?;
    let resolved_base = canonical_or_resolved_ancestors(&norm_base, allowed_base)
        .unwrap_or_else(|| norm_base.clone());
    let resolved_under = path_is_same_or_ancestor(&resolved_base, &resolved_path, case_insensitive)
        && !paths_equal(&resolved_base, &resolved_path, case_insensitive);
    if !resolved_under {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: format!(
                "resolved path escapes allowed directory `{}`",
                allowed_base.display()
            ),
        });
    }

    Ok(())
}

fn canonical_or_resolved_ancestors(normalized: &Path, original: &Path) -> Option<PathBuf> {
    fs::canonicalize(normalized)
        .ok()
        .or_else(|| resolve_with_canonical_ancestors(normalized, original).ok())
}

struct ResolvedPair<'a> {
    original: &'a Path,
    normalized: &'a Path,
    canonical: Option<&'a Path>,
}

fn check_protected_home_subdirs(
    target: &ResolvedPair<'_>,
    home: &ResolvedPair<'_>,
    case_insensitive: bool,
) -> Result<()> {
    for sub in PROTECTED_HOME_SUBDIRS {
        let protected_lex = home.normalized.join(sub);
        let protected_canon = fs::canonicalize(&protected_lex)
            .ok()
            .or_else(|| home.canonical.map(|ch| ch.join(sub)));
        let matches_lex = paths_equal(target.normalized, &protected_lex, case_insensitive);
        let matches_canon = target
            .canonical
            .zip(protected_canon.as_deref())
            .is_some_and(|(cp, pc)| paths_equal(cp, pc, case_insensitive));
        if matches_lex || matches_canon {
            return Err(CleanerError::UnsafePath {
                path: target.original.to_path_buf(),
                reason: format!(
                    "direct deletion of protected user directory `~/{sub}` is forbidden"
                ),
            });
        }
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

    let canon_path = canonical_or_resolved_ancestors(&normalized_path, path);
    let canon_home = canonical_or_resolved_ancestors(&normalized_home, home_dir);
    let is_home_or_ancestor =
        path_is_same_or_ancestor(&normalized_path, &normalized_home, case_insensitive)
            || canon_path
                .as_deref()
                .zip(canon_home.as_deref())
                .is_some_and(|(cp, ch)| path_is_same_or_ancestor(cp, ch, case_insensitive));

    if is_home_or_ancestor {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory or its ancestor is forbidden"
                .to_string(),
        });
    }

    let target_pair = ResolvedPair {
        original: path,
        normalized: &normalized_path,
        canonical: canon_path.as_deref(),
    };
    let home_pair = ResolvedPair {
        original: home_dir,
        normalized: &normalized_home,
        canonical: canon_home.as_deref(),
    };
    check_protected_home_subdirs(&target_pair, &home_pair, case_insensitive)
}
