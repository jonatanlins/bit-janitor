use crate::core::error::{CleanerError, Result};
use std::path::{Component, Path, PathBuf};

const FORBIDDEN_EXACT_DIRS: &[&str] = &[
    "/",
    "/nix",
    "/nix/var",
    "/nix/var/nix",
    "/home",
    "/root",
    "/var",
    "/var/cache",
    "/var/cache/dnf",
    "/var/cache/libdnf5",
    "/var/cache/zypp",
    "/var/lib",
    "/var/lib/systemd",
    "/var/folders",
    "/tmp",
    "/var/tmp",
    // macOS system roots and canonical `/private/*` paths
    "/System",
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
        "/etc",
        "direct deletion inside system configuration directory /etc is forbidden",
    ),
    (
        "/private/etc",
        "direct deletion inside system configuration directory /private/etc is forbidden",
    ),
    (
        "/usr",
        "direct deletion inside system directory /usr is forbidden",
    ),
    (
        "/boot",
        "direct deletion inside system boot directory /boot is forbidden",
    ),
    (
        "/proc",
        "direct deletion inside kernel virtual filesystem /proc is forbidden",
    ),
    (
        "/sys",
        "direct deletion inside kernel virtual filesystem /sys is forbidden",
    ),
    (
        "/dev",
        "direct deletion inside device filesystem /dev is forbidden",
    ),
    (
        "/run",
        "direct deletion inside runtime directory /run is forbidden",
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

pub(super) const PROTECTED_HOME_SUBDIRS: &[&str] = &[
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

pub(super) fn normalize_lexical(path: &Path) -> Result<PathBuf> {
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

pub(super) fn paths_equal(a: &Path, b: &Path, case_insensitive: bool) -> bool {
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
pub(super) fn path_is_same_or_ancestor(
    candidate: &Path,
    target: &Path,
    case_insensitive: bool,
) -> bool {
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

pub(crate) fn check_normalized_forbidden_with_case(
    normalized: &Path,
    original: &Path,
    case_insensitive: bool,
) -> Result<()> {
    for (prefix, reason) in FORBIDDEN_PREFIXES {
        if path_is_same_or_ancestor(Path::new(prefix), normalized, case_insensitive) {
            return Err(CleanerError::UnsafePath {
                path: original.to_path_buf(),
                reason: (*reason).to_string(),
            });
        }
    }

    for forbidden in FORBIDDEN_EXACT_DIRS {
        if paths_equal(normalized, Path::new(forbidden), case_insensitive) {
            return Err(CleanerError::UnsafePath {
                path: original.to_path_buf(),
                reason: format!("direct deletion of system directory `{forbidden}` is forbidden"),
            });
        }
    }

    Ok(())
}

pub(super) fn check_normalized_forbidden(normalized: &Path, original: &Path) -> Result<()> {
    check_normalized_forbidden_with_case(normalized, original, cfg!(target_os = "macos"))
}
