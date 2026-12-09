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
    "/var/lib",
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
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

fn check_normalized_forbidden(normalized: &Path, original: &Path) -> Result<()> {
    if normalized.starts_with("/nix/store") {
        return Err(CleanerError::UnsafePath {
            path: original.to_path_buf(),
            reason: "direct deletion inside /nix/store is forbidden; use nix-collect-garbage"
                .to_string(),
        });
    }

    if normalized.starts_with("/nix/var/nix/profiles") {
        return Err(CleanerError::UnsafePath {
            path: original.to_path_buf(),
            reason: "direct deletion inside /nix/var/nix/profiles is forbidden; use nix-env --delete-generations"
                .to_string(),
        });
    }

    for forbidden in FORBIDDEN_EXACT_DIRS {
        if normalized == Path::new(forbidden) {
            return Err(CleanerError::UnsafePath {
                path: original.to_path_buf(),
                reason: format!("direct deletion of system directory `{forbidden}` is forbidden"),
            });
        }
    }

    Ok(())
}

/// Validates that `path` is safe for direct filesystem removal.
///
/// Rejects relative paths, `..` traversal, anything inside `/nix/store` or
/// `/nix/var/nix/profiles`, and critical root/system directories such as `/` or `/tmp`.
/// For non-symlinks, also verifies the canonical target does not resolve inside
/// protected Nix directories.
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

/// Validates that `path` is safe for direct user cache cleanup, additionally forbidding `home_dir`.
pub fn assert_safe_user_clean_dir(path: &Path, home_dir: &Path) -> Result<()> {
    assert_safe_direct_delete(path)?;

    let normalized_path = normalize_lexical(path)?;
    let normalized_home = normalize_lexical(home_dir)?;
    if normalized_path == normalized_home {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory is forbidden".to_string(),
        });
    }

    if let (Ok(canon_path), Ok(canon_home)) = (
        fs::canonicalize(&normalized_path),
        fs::canonicalize(&normalized_home),
    ) && canon_path == canon_home
    {
        return Err(CleanerError::UnsafePath {
            path: path.to_path_buf(),
            reason: "direct deletion of the user home directory is forbidden".to_string(),
        });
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
}
