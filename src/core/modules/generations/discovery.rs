use crate::core::error::{CleanerError, Result};
use crate::core::format::checked_cutoff_days;
use crate::core::modules::nix_common::resolve_nix_bin;
use crate::core::types::{RetentionPolicy, ScanContext};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::fs::{self, DirEntry};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Discovered Nix profile generation symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generation {
    pub number: u64,
    pub path: PathBuf,
    pub target: PathBuf,
    pub created_at: DateTime<Utc>,
    pub is_current: bool,
}

struct ActiveProfileTargets {
    active_name: Option<String>,
    active_target: Option<PathBuf>,
    booted_target: Option<PathBuf>,
}

impl ActiveProfileTargets {
    fn resolve(dir: &Path, prefix: &str, booted_system: Option<&Path>) -> Self {
        let active_link = dir.join(prefix);
        let active_name = fs::read_link(&active_link)
            .ok()
            .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()));
        let active_target = fs::canonicalize(&active_link).ok();
        let booted_target = booted_system
            .filter(|p| !p.as_os_str().is_empty())
            .and_then(|p| fs::canonicalize(p).ok());
        Self {
            active_name,
            active_target,
            booted_target,
        }
    }

    fn matches(&self, name: &str, path: &Path) -> bool {
        let matches_name = self.active_name.as_deref() == Some(name);
        let cand_canon = fs::canonicalize(path).ok();
        let matches_target = self
            .active_target
            .as_ref()
            .zip(cand_canon.as_ref())
            .is_some_and(|(active, cand)| cand == active);
        let matches_booted = self
            .booted_target
            .as_ref()
            .zip(cand_canon.as_ref())
            .is_some_and(|(booted, cand)| cand == booted);
        matches_name || matches_target || matches_booted
    }
}

pub(super) fn list_generations(dir: &Path, prefix: &str) -> Result<Vec<Generation>> {
    list_generations_with_booted(dir, prefix, None)
}

pub(super) fn list_generations_with_booted(
    dir: &Path,
    prefix: &str,
    booted_system: Option<&Path>,
) -> Result<Vec<Generation>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let active_targets = ActiveProfileTargets::resolve(dir, prefix, booted_system);
    let expected_prefix = format!("{prefix}-");
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CleanerError::io(dir, e)),
    };

    let mut generations: Vec<Generation> = entries
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| parse_generation_entry(&entry, &expected_prefix, &active_targets))
        .collect();

    generations.sort_by_key(|g| std::cmp::Reverse(g.number));
    Ok(generations)
}

fn parse_generation_entry(
    entry: &DirEntry,
    expected_prefix: &str,
    active_targets: &ActiveProfileTargets,
) -> Option<Generation> {
    let name_os = entry.file_name();
    let name = name_os.to_string_lossy();
    let num_str = name.strip_prefix(expected_prefix)?.strip_suffix("-link")?;
    let number = num_str.parse::<u64>().ok()?;

    let path = entry.path();
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }

    let target = fs::read_link(&path).unwrap_or_else(|_| path.clone());
    // TODO(audit): Unreadable symlink mtime falls back to `Utc::now()`, which is
    // conservative for `--days` retention but non-deterministic on `stat` failure.
    let created_at = meta
        .modified()
        .map(DateTime::<Utc>::from)
        .unwrap_or_else(|_| Utc::now());
    let is_current = active_targets.matches(&name, &path);

    Some(Generation {
        number,
        path,
        target,
        created_at,
        is_current,
    })
}

pub(super) fn select_removable_generations(
    gens: &[Generation],
    policy: &RetentionPolicy,
    now: DateTime<Utc>,
) -> Vec<Generation> {
    let mut sorted = gens.to_vec();
    sorted.sort_by_key(|g| std::cmp::Reverse(g.number));

    let cutoff = match policy.older_than_days {
        Some(days) => match checked_cutoff_days(now, days) {
            Some(dt) => Some(dt),
            None => return Vec::new(),
        },
        None => None,
    };

    let has_current = sorted.iter().any(|g| g.is_current);
    let effective_keep = match policy.keep_generations {
        Some(0) if !has_current => Some(1),
        other => other,
    };

    sorted
        .into_iter()
        .enumerate()
        .filter(|(idx, g)| {
            if g.is_current {
                return false;
            }
            if let Some(keep) = effective_keep
                && *idx < keep
            {
                return false;
            }
            if let Some(cutoff_dt) = cutoff
                && g.created_at > cutoff_dt
            {
                return false;
            }
            true
        })
        .map(|(_, g)| g)
        .collect()
}

pub(super) fn resolve_hm_dir(ctx: &ScanContext) -> Option<PathBuf> {
    if !list_generations(&ctx.paths.hm_profiles_dir, "home-manager")
        .unwrap_or_default()
        .is_empty()
    {
        return Some(ctx.paths.hm_profiles_dir.clone());
    }
    if let Some(legacy) = &ctx.paths.legacy_hm_profiles_dir
        && !list_generations(legacy, "home-manager")
            .unwrap_or_default()
            .is_empty()
    {
        return Some(legacy.clone());
    }
    None
}

fn parse_path_info_output(stdout: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(path) = parts.next() else {
            continue;
        };
        let Some(size_str) = parts.next() else {
            continue;
        };
        if let Ok(bytes) = size_str.parse::<u64>() {
            map.insert(path.to_string(), bytes);
        }
    }
    map
}

fn query_closure_nar_sizes(
    ctx: &ScanContext,
    paths: &[PathBuf],
    warnings: &mut Vec<String>,
) -> Result<Option<HashMap<String, u64>>> {
    ctx.check_cancelled()?;
    if paths.is_empty() {
        return Ok(Some(HashMap::new()));
    }
    let Some(nix_bin) = resolve_nix_bin(
        ctx.runner.as_ref(),
        &ctx.paths.home_dir,
        &ctx.paths.xdg_state_home,
        "nix",
    ) else {
        return Ok(None);
    };

    let mut args: Vec<String> = vec![
        "--extra-experimental-features".to_string(),
        "nix-command".to_string(),
        "path-info".to_string(),
        "-r".to_string(),
        "-s".to_string(),
    ];
    for p in paths {
        args.push(p.to_string_lossy().into_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match ctx.runner.run(&nix_bin, &arg_refs) {
        Ok(out) => Ok(Some(parse_path_info_output(&out.stdout))),
        Err(CleanerError::Cancelled) => Err(CleanerError::Cancelled),
        Err(err) => {
            warnings.push(format!("Could not estimate generation closure size: {err}"));
            Ok(None)
        }
    }
}

pub(super) fn estimate_exclusive_bytes(
    ctx: &ScanContext,
    all_gens: &[Generation],
    removable: &[Generation],
    warnings: &mut Vec<String>,
) -> Result<HashMap<u64, u64>> {
    let mut result = HashMap::new();
    if removable.is_empty() {
        return Ok(result);
    }

    let removable_nums: HashSet<u64> = removable.iter().map(|g| g.number).collect();
    let kept_paths: Vec<PathBuf> = all_gens
        .iter()
        .filter(|g| !removable_nums.contains(&g.number))
        .map(|g| g.path.clone())
        .collect();
    let removable_paths: Vec<PathBuf> = removable.iter().map(|g| g.path.clone()).collect();

    let Some(removable_map) = query_closure_nar_sizes(ctx, &removable_paths, warnings)? else {
        return Ok(result);
    };
    let kept_map = if kept_paths.is_empty() {
        HashMap::new()
    } else {
        let Some(map) = query_closure_nar_sizes(ctx, &kept_paths, warnings)? else {
            // Do not treat a failed kept-closure query as empty; doing so would count shared
            // system packages as exclusively reclaimable.
            return Ok(result);
        };
        map
    };

    let exclusive_total: u64 = removable_map
        .iter()
        .filter(|(store_path, _)| !kept_map.contains_key(*store_path))
        .fold(0u64, |acc, (_, bytes)| acc.saturating_add(*bytes));

    let count = removable.len() as u64;
    let base = exclusive_total / count;
    let rem = exclusive_total % count;
    for (idx, g) in removable.iter().enumerate() {
        let share = base + if (idx as u64) < rem { 1 } else { 0 };
        result.insert(g.number, share);
    }
    Ok(result)
}
