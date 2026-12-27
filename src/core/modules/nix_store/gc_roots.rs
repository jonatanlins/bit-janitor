use crate::core::cancel::CancelToken;
use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::format::parse_human_size;
use crate::core::modules::nix_common::resolve_nix_bin;
use crate::core::types::ScanContext;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use walkdir::{DirEntry, WalkDir};

const PRUNED_DIR_NAMES: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".cargo",
    ".cache",
    ".local",
    ".nix-profile",
    ".nix-defexpr",
    ".Trash",
];

/// Top-level `$HOME` directories guarded by macOS TCC or containing large Apple app data.
/// Pruned only at depth 1 directly under `$HOME` so project subdirectories like `~/Projects/app/Library` are unaffected.
const MACOS_TCC_TOP_LEVEL_PRUNED_DIRS: &[&str] = &[
    "Library",
    "Desktop",
    "Documents",
    "Downloads",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "Applications",
    ".Trash",
];

/// Opaque macOS bundle directories pruned at any depth during `$HOME` GC-root traversal.
const MACOS_PRUNED_BUNDLE_SUFFIXES: &[&str] = &[
    ".app",
    ".framework",
    ".photoslibrary",
    ".musiclibrary",
    ".tvlibrary",
    ".bundle",
    ".xcodeproj",
    ".xcworkspace",
    ".utm",
    ".vmwarevm",
];

/// `(symlink_path, target_path, target_exists)` tuple discovered during GC-root traversal.
pub type ResultSymlinkEntry = (PathBuf, PathBuf, bool);

fn should_descend(entry: &DirEntry, root: &Path, platform: HostPlatform) -> bool {
    if entry.path() == root || !entry.file_type().is_dir() {
        return true;
    }
    let name = entry.file_name().to_string_lossy();
    if PRUNED_DIR_NAMES.contains(&name.as_ref()) {
        return false;
    }
    if platform == HostPlatform::MacOs {
        if entry.depth() == 1
            && MACOS_TCC_TOP_LEVEL_PRUNED_DIRS
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
        {
            return false;
        }
        let lower = name.to_ascii_lowercase();
        if MACOS_PRUNED_BUNDLE_SUFFIXES
            .iter()
            .any(|suffix| lower.ends_with(suffix))
        {
            return false;
        }
    }
    true
}

pub(super) fn find_result_symlinks_cancellable(
    root: &Path,
    max_depth: usize,
    platform: HostPlatform,
    cancel: &CancelToken,
) -> Result<(Vec<ResultSymlinkEntry>, usize)> {
    cancel.check()?;
    if !root.exists() {
        return Ok((Vec::new(), 0));
    }

    let mut found = Vec::new();
    let mut permission_denied_count = 0usize;
    let walker = WalkDir::new(root)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| should_descend(e, root, platform));

    for entry_res in walker {
        cancel.check()?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                if err
                    .io_error()
                    .is_some_and(|io_err| io_err.kind() == ErrorKind::PermissionDenied)
                {
                    permission_denied_count += 1;
                }
                continue;
            }
        };
        if let Some(symlink_entry) = inspect_result_symlink(&entry) {
            found.push(symlink_entry);
        }
    }

    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((found, permission_denied_count))
}

fn inspect_result_symlink(entry: &DirEntry) -> Option<ResultSymlinkEntry> {
    if !entry.file_type().is_symlink() {
        return None;
    }
    let file_name = entry.file_name().to_string_lossy();
    if !file_name.starts_with("result") {
        return None;
    }
    let path = entry.path().to_path_buf();
    let target = fs::read_link(&path).ok()?;
    if !target.starts_with("/nix/store") {
        return None;
    }
    let target_exists = target.exists();
    Some((path, target, target_exists))
}

pub(super) fn find_result_symlinks_for_platform(
    root: &Path,
    max_depth: usize,
    platform: HostPlatform,
) -> (Vec<ResultSymlinkEntry>, usize) {
    let cancel = CancelToken::new();
    find_result_symlinks_cancellable(root, max_depth, platform, &cancel).unwrap_or_default()
}

pub(super) fn find_result_symlinks(root: &Path, max_depth: usize) -> Vec<(PathBuf, PathBuf, bool)> {
    find_result_symlinks_for_platform(root, max_depth, HostPlatform::Linux).0
}

pub(super) fn query_closure_sizes(
    ctx: &ScanContext,
    targets: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Result<HashMap<String, u64>> {
    let mut sizes = HashMap::new();
    if targets.is_empty() {
        return Ok(sizes);
    }
    let Some(nix_bin) = resolve_nix_bin(
        ctx.runner.as_ref(),
        &ctx.paths.home_dir,
        &ctx.paths.xdg_state_home,
        "nix",
    ) else {
        return Ok(sizes);
    };

    let unique: Vec<PathBuf> = targets
        .iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .cloned()
        .collect();

    let mut args = vec![
        "--extra-experimental-features".to_string(),
        "nix-command".to_string(),
        "path-info".to_string(),
        "--closure-size".to_string(),
    ];
    args.extend(unique.iter().map(|t| t.to_string_lossy().into_owned()));
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match ctx.runner.run(&nix_bin, &refs) {
        Ok(out) => parse_path_info_lines(&out.stdout, &mut sizes),
        Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
        Err(_) if unique.len() > 1 => {
            let failed = query_closure_sizes_individually(ctx, &nix_bin, &unique, &mut sizes)?;
            if failed > 0 {
                warnings.push(format!(
                    "Could not query closure size for {failed} GC root target(s)"
                ));
            }
        }
        Err(err) => {
            warnings.push(format!("Could not query GC root closure sizes: {err}"));
        }
    }
    Ok(sizes)
}

fn query_closure_sizes_individually(
    ctx: &ScanContext,
    nix_bin: &str,
    targets: &[PathBuf],
    sizes: &mut HashMap<String, u64>,
) -> Result<usize> {
    let mut failed_targets = 0usize;
    for target in targets {
        ctx.check_cancelled()?;
        let t_str = target.to_string_lossy();
        match ctx.runner.run(
            nix_bin,
            &[
                "--extra-experimental-features",
                "nix-command",
                "path-info",
                "--closure-size",
                t_str.as_ref(),
            ],
        ) {
            Ok(out) => parse_path_info_lines(&out.stdout, sizes),
            Err(CleanerError::Cancelled) => return Err(CleanerError::Cancelled),
            Err(_) => failed_targets += 1,
        }
    }
    Ok(failed_targets)
}

fn parse_path_info_lines(stdout: &str, out: &mut HashMap<String, u64>) {
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(p) = parts.next() else {
            continue;
        };
        let Some(sz) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        out.insert(p.to_string(), sz);
    }
}

/// Attempts to extract freed bytes from `nix-collect-garbage` or `nix store optimise` output.
pub(super) fn parse_nix_freed_bytes(output: &str) -> u64 {
    // Common lines:
    // "123 store paths deleted, 456.78 MiB freed"
    // "12.34 MiB freed by hard-linking 56 files"
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find(" freed") {
            let prefix = line[..idx].trim();
            let tokens: Vec<&str> = prefix.split_whitespace().collect();
            if tokens.len() >= 2 {
                let candidate = format!(
                    "{}{}",
                    tokens[tokens.len() - 2].trim_start_matches(','),
                    tokens[tokens.len() - 1]
                );
                if let Some(bytes) = parse_human_size(&candidate) {
                    return bytes;
                }
            }
            if let Some(last) = tokens.last()
                && let Some(bytes) = parse_human_size(last.trim_start_matches(','))
            {
                return bytes;
            }
        }
    }
    0
}
