//! Installed-app footprint. On Linux an app is a package that ships a visible menu entry
//! (`.desktop` file), a Flatpak, or an unpackaged directory in `/opt`.

use super::directory_bytes;
use crate::core::cancel::CancelToken;
use crate::core::command::{CommandRunner, HostPlatform};
use crate::core::error::{CleanerError, Result};
use crate::core::platform::{HostCapabilities, HostPaths, LinuxDistro};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const NIX_HASH_PREFIX_LEN: usize = 33;
const MIN_NIX_NAME_STEM_LEN: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct AppTotals {
    pub total: u64,
    pub in_home: u64,
}

pub(super) fn measure(
    runner: &dyn CommandRunner,
    capabilities: &HostCapabilities,
    paths: &HostPaths,
    cancel: &CancelToken,
) -> Result<AppTotals> {
    let (shared, user_dir) = match capabilities.platform {
        HostPlatform::MacOs => (
            directory_bytes(Path::new("/Applications"), cancel)?,
            paths.home_dir.join("Applications"),
        ),
        HostPlatform::Linux => (
            directory_bytes(Path::new("/var/lib/flatpak"), cancel)?
                .saturating_add(packaged_bytes(runner, capabilities.distro, cancel)?)
                .saturating_add(nix_bytes(runner, paths, cancel)?),
            paths.xdg_data_home.join("flatpak"),
        ),
    };
    let user = directory_bytes(&user_dir, cancel)?;
    Ok(AppTotals {
        total: shared.saturating_add(user),
        // `XDG_DATA_HOME` can point outside the home directory.
        in_home: if is_inside(&user_dir, &paths.home_dir) {
            user
        } else {
            0
        },
    })
}

/// Compares resolved paths, because either one can go through a symlink.
pub(super) fn is_inside(dir: &Path, parent: &Path) -> bool {
    match (fs::canonicalize(dir), fs::canonicalize(parent)) {
        (Ok(dir), Ok(parent)) => dir.starts_with(parent),
        _ => false,
    }
}

fn list_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    fs::read_dir(dir)
        .and_then(|entries| entries.map(|e| e.map(|e| e.path())).collect())
        .map_err(|e| CleanerError::io(dir, e))
}

/// Lists menu entries in `dir`, skipping hidden ones and broken links.
pub(super) fn visible_menu_entries(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries: Vec<PathBuf> = list_dir(dir)?
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "desktop"))
        .filter(|path| {
            fs::read(path).is_ok_and(|raw| {
                !String::from_utf8_lossy(&raw)
                    .lines()
                    .any(|line| line.trim() == "NoDisplay=true")
            })
        })
        .collect();
    entries.sort();
    Ok(entries)
}

fn packaged_bytes(
    runner: &dyn CommandRunner,
    distro: Option<LinuxDistro>,
    cancel: &CancelToken,
) -> Result<u64> {
    let entries = visible_menu_entries(Path::new("/usr/share/applications"))?;
    let opt_dirs = list_dir(Path::new("/opt"))?;
    let (packages, unowned) = match distro {
        Some(LinuxDistro::DebianUbuntu) => dpkg_bytes(runner, &entries)
            .map(|bytes| (bytes, unowned_by("dpkg-query", "-S", runner, opt_dirs)))?,
        Some(LinuxDistro::Fedora | LinuxDistro::OpenSuse) => rpm_bytes(runner, &entries)
            .map(|bytes| (bytes, unowned_by("rpm", "-qf", runner, opt_dirs)))?,
        Some(LinuxDistro::Arch) => pacman_bytes(Path::new("/var/lib/pacman/local"), &entries)
            .map(|bytes| (bytes, unowned_by("pacman", "-Qoq", runner, opt_dirs)))?,
        _ => (0, opt_dirs),
    };
    unowned.iter().try_fold(packages, |sum, dir| {
        Ok(sum.saturating_add(directory_bytes(dir, cancel)?))
    })
}

/// Drops directories that belong to a package, because the package size already covers them.
fn unowned_by(
    program: &str,
    query: &str,
    runner: &dyn CommandRunner,
    dirs: Vec<PathBuf>,
) -> Vec<PathBuf> {
    dirs.into_iter()
        .filter(|dir| {
            runner
                .run(program, &[query, &dir.to_string_lossy()])
                .is_err()
        })
        .collect()
}

fn with_args<'a>(fixed: &[&'a str], rest: &'a [String]) -> Vec<&'a str> {
    fixed
        .iter()
        .copied()
        .chain(rest.iter().map(String::as_str))
        .collect()
}

fn to_args(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

pub(super) fn dpkg_bytes(runner: &dyn CommandRunner, entries: &[PathBuf]) -> Result<u64> {
    if entries.is_empty() {
        return Ok(0);
    }
    let files = to_args(entries);
    // Exits non-zero when any file has no owner, but still prints the owners it found.
    let owners = runner.run_allow_nonzero("dpkg-query", &with_args(&["-S"], &files))?;
    let packages: Vec<String> = owners
        .stdout
        .lines()
        .filter(|line| !line.starts_with("diversion by ") && !line.starts_with("local diversion "))
        .filter_map(|line| line.rsplit_once(": "))
        .flat_map(|(names, _)| names.split(", "))
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if packages.is_empty() {
        return Ok(0);
    }
    let sizes = runner.run(
        "dpkg-query",
        &with_args(&["-W", "-f=${Installed-Size}\n"], &packages),
    )?;
    Ok(sizes
        .stdout
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .fold(0, |sum, kib| sum.saturating_add(kib.saturating_mul(1024))))
}

pub(super) fn rpm_bytes(runner: &dyn CommandRunner, entries: &[PathBuf]) -> Result<u64> {
    if entries.is_empty() {
        return Ok(0);
    }
    let files = to_args(entries);
    let out = runner.run_allow_nonzero(
        "rpm",
        &with_args(&["-qf", "--qf", "%{NAME}\t%{SIZE}\n"], &files),
    )?;
    let packages: BTreeSet<(&str, u64)> = out
        .stdout
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter_map(|(name, size)| Some((name, size.trim().parse().ok()?)))
        .collect();
    Ok(packages
        .iter()
        .fold(0, |sum, (_, size)| sum.saturating_add(*size)))
}

pub(super) fn pacman_bytes(local_db: &Path, entries: &[PathBuf]) -> Result<u64> {
    let mut total = 0u64;
    for package in list_dir(local_db)? {
        let Ok(files) = fs::read_to_string(package.join("files")) else {
            continue;
        };
        let has_menu_entry = files
            .lines()
            .any(|file| entries.contains(&Path::new("/").join(file)));
        if !has_menu_entry {
            continue;
        }
        let desc_path = package.join("desc");
        let desc = fs::read_to_string(&desc_path).map_err(|e| CleanerError::io(&desc_path, e))?;
        // pacman leaves out `%SIZE%` when the package has no size.
        let size = desc
            .lines()
            .skip_while(|line| *line != "%SIZE%")
            .nth(1)
            .and_then(|line| line.trim().parse::<u64>().ok())
            .unwrap_or(0);
        total = total.saturating_add(size);
    }
    Ok(total)
}

/// Returns `name` without its store hash, or `None` when it does not look like a store entry.
fn nix_package_name(store_path: &str) -> Option<&str> {
    store_path.rsplit('/').next()?.get(NIX_HASH_PREFIX_LEN..)
}

/// Keeps the references that are parts of the same app, e.g. `firefox-unwrapped` for `firefox`.
pub(super) fn same_app_references<'a>(app: &str, references: &'a str) -> Vec<&'a str> {
    let stem: &str = nix_package_name(app)
        .and_then(|name| name.split(['-', '.']).next())
        .unwrap_or_default();
    if stem.len() < MIN_NIX_NAME_STEM_LEN {
        return Vec::new();
    }
    references
        .lines()
        .map(str::trim)
        .filter(|path| nix_package_name(path).is_some_and(|name| name.starts_with(stem)))
        .collect()
}

fn nix_bytes(runner: &dyn CommandRunner, paths: &HostPaths, cancel: &CancelToken) -> Result<u64> {
    if !paths.nix_store_dir.is_dir() || !runner.command_exists("nix-store") {
        return Ok(0);
    }
    let mut profiles = vec![
        PathBuf::from("/run/current-system/sw"),
        paths.home_dir.join(".nix-profile"),
        paths.xdg_state_home.join("nix/profile"),
    ];
    if let Some(user) = paths.home_dir.file_name() {
        profiles.push(Path::new("/etc/profiles/per-user").join(user));
    }

    let mut apps = BTreeSet::new();
    for profile in profiles {
        for entry in visible_menu_entries(&profile.join("share/applications"))? {
            let real = fs::canonicalize(&entry).map_err(|e| CleanerError::io(&entry, e))?;
            if let Ok(inside) = real.strip_prefix(&paths.nix_store_dir)
                && let Some(package) = inside.components().next()
            {
                let store_path = paths.nix_store_dir.join(package);
                apps.insert(store_path.to_string_lossy().into_owned());
            }
        }
    }

    let mut store_paths = apps.clone();
    for app in &apps {
        cancel.check()?;
        let references = runner.run("nix-store", &["--query", "--references", app])?;
        store_paths.extend(
            same_app_references(app, &references.stdout)
                .into_iter()
                .map(str::to_string),
        );
    }
    if store_paths.is_empty() {
        return Ok(0);
    }
    let args: Vec<String> = store_paths.into_iter().collect();
    let sizes = runner.run("nix-store", &with_args(&["--query", "--size"], &args))?;
    Ok(sizes
        .stdout
        .lines()
        .filter_map(|line| line.trim().parse::<u64>().ok())
        .fold(0, u64::saturating_add))
}
