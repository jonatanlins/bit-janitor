use crate::core::error::{CleanerError, Result};
use std::fs;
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

    if let Ok(meta) = fs::symlink_metadata(&normalized)
        && !meta.file_type().is_symlink()
        && let Ok(canonical) = fs::canonicalize(&normalized)
    {
        check_normalized_forbidden(&canonical, path)?;
    }

    Ok(())
}

/// Validates that `path` is safe for direct user cache cleanup, additionally forbidding `home_dir`
/// and protected top-level user directories (`~/Library`, `~/Library/Caches`, `~/Documents`, etc.).
pub fn assert_safe_user_clean_dir(path: &Path, home_dir: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;

    let case_insensitive = cfg!(target_os = "macos");
    let normalized_path = normalize_lexical(path)?;
    let normalized_home = normalize_lexical(home_dir)?;

    if paths_equal(&normalized_path, &normalized_home, case_insensitive) {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory is forbidden".to_string(),
        });
    }

    let canon_path = fs::canonicalize(&normalized_path).ok();
    let canon_home = fs::canonicalize(&normalized_home).ok();
    if let (Some(cp), Some(ch)) = (&canon_path, &canon_home)
        && paths_equal(cp, ch, case_insensitive)
    {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory is forbidden".to_string(),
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

/// Safely removes a single file or symlink after verifying [`assert_safe_direct_delete`].
pub fn safe_remove_file(path: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;
    fs::remove_file(path).map_err(|e| CleanerError::io(path, e))
}

/// Safely removes a directory tree after verifying [`assert_safe_direct_delete`].
pub fn safe_remove_dir_all(path: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;
    fs::remove_dir_all(path).map_err(|e| CleanerError::io(path, e))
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
            .map(|m| m.len())
            .sum()
    } else {
        0
    }
}

/// Removes all child entries inside `dir` (preserving `dir` itself) after validating safety.
///
/// Returns the total bytes removed.
pub fn safe_remove_dir_contents(dir: &Path) -> Result<u64> {
    assert_safe_direct_delete(dir)?;
    if !dir.exists() {
        return Ok(0);
    }

    let meta = fs::symlink_metadata(dir).map_err(|e| CleanerError::io(dir, e))?;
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
        let child = entry.path();
        assert_safe_direct_delete(&child)?;
        let child_bytes = measure_path_bytes(&child);
        let child_meta = fs::symlink_metadata(&child).map_err(|e| CleanerError::io(&child, e))?;
        if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
            fs::remove_dir_all(&child).map_err(|e| CleanerError::io(&child, e))?;
        } else {
            fs::remove_file(&child).map_err(|e| CleanerError::io(&child, e))?;
        }
        freed = freed.saturating_add(child_bytes);
    }

    Ok(freed)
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
}
