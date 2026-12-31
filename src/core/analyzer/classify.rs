use crate::core::analyzer::types::{FootprintCategory, NodeKind};
use crate::core::command::HostPlatform;
use std::path::Path;

const LINUX_VIRTUAL_PATHS: &[&str] = &["/proc", "/sys", "/dev", "/run"];

const MACOS_VIRTUAL_OR_FIRMLINK_PATHS: &[&str] = &[
    "/dev",
    "/Volumes",
    "/System/Volumes/Data",
    "/System/Volumes/Data/Volumes",
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Recovery",
    "/System/Volumes/Update",
];

const DIRECTORY_PATH_SUFFIXES: &[(&str, FootprintCategory)] = &[
    (
        "Library/Developer/Xcode/DerivedData",
        FootprintCategory::BuildArtifacts,
    ),
    (
        "Library/Developer/Xcode/Archives",
        FootprintCategory::BuildArtifacts,
    ),
    ("pkg/mod", FootprintCategory::Dependencies),
    ("Library/Caches", FootprintCategory::Caches),
    (
        "Library/Containers/com.docker.docker",
        FootprintCategory::ContainersAndVms,
    ),
    (
        "Library/Developer/CoreSimulator",
        FootprintCategory::ContainersAndVms,
    ),
    (
        ".local/share/containers",
        FootprintCategory::ContainersAndVms,
    ),
    ("var/lib/docker", FootprintCategory::ContainersAndVms),
    ("var/lib/containers", FootprintCategory::ContainersAndVms),
    ("var/lib/libvirt", FootprintCategory::ContainersAndVms),
    ("Library/Logs", FootprintCategory::LogsAndCrashData),
    ("var/log", FootprintCategory::LogsAndCrashData),
    (
        "var/lib/systemd/coredump",
        FootprintCategory::LogsAndCrashData,
    ),
    ("nix/store", FootprintCategory::AppOrPackageStore),
    ("var/lib/flatpak", FootprintCategory::AppOrPackageStore),
    (".local/share/flatpak", FootprintCategory::AppOrPackageStore),
    ("var/cache/pacman", FootprintCategory::AppOrPackageStore),
    ("var/cache/dnf", FootprintCategory::AppOrPackageStore),
    (
        "Library/Application Support",
        FootprintCategory::AppOrPackageStore,
    ),
    ("opt/homebrew", FootprintCategory::AppOrPackageStore),
    ("usr/local/Cellar", FootprintCategory::AppOrPackageStore),
    ("Steam/steamapps", FootprintCategory::AppOrPackageStore),
];

/// Returns `true` when `path` is a kernel pseudo-filesystem or macOS APFS firmlink
/// that must not be traversed when descending from an ancestor directory.
///
/// Always returns `false` when `path == root` so explicitly targeting a path still works.
pub fn is_virtual_or_firmlink_path(path: &Path, root: &Path, platform: HostPlatform) -> bool {
    if path == root {
        return false;
    }
    let blocked = match platform {
        HostPlatform::Linux => LINUX_VIRTUAL_PATHS,
        HostPlatform::MacOs => MACOS_VIRTUAL_OR_FIRMLINK_PATHS,
    };
    blocked.iter().any(|candidate| path == Path::new(candidate))
}

/// Assigns a factual [`FootprintCategory`] to a well-known directory or file entry, if recognized.
pub fn classify_node(name: &str, path: &Path, kind: NodeKind) -> Option<FootprintCategory> {
    match kind {
        NodeKind::Directory => classify_directory(name, path),
        NodeKind::File => classify_file(name),
    }
}

fn classify_directory(name: &str, path: &Path) -> Option<FootprintCategory> {
    classify_directory_path(path).or_else(|| classify_directory_name(name))
}

fn classify_directory_path(path: &Path) -> Option<FootprintCategory> {
    DIRECTORY_PATH_SUFFIXES
        .iter()
        .find(|(suffix, _)| path.ends_with(suffix))
        .map(|(_, category)| *category)
}

fn classify_directory_name(name: &str) -> Option<FootprintCategory> {
    match name {
        "target"
        | "dist"
        | "build"
        | "out"
        | ".next"
        | ".nuxt"
        | ".turbo"
        | ".svelte-kit"
        | "DerivedData"
        | "CMakeFiles"
        | "_build"
        | "zig-out"
        | "bazel-out"
        | "bazel-bin"
        | "cmake-build-debug"
        | "cmake-build-release" => Some(FootprintCategory::BuildArtifacts),
        "node_modules" | ".venv" | "venv" | "virtualenv" | ".tox" | ".conda" | ".cargo"
        | ".rustup" | ".npm" | ".pnpm-store" | ".yarn" | ".m2" | ".gradle" | ".nuget" | "Pods"
        | "Carthage" | "site-packages" | ".pub-cache" | "bower_components" => {
            Some(FootprintCategory::Dependencies)
        }
        ".cache" | "Caches" | "Cache" | "cache" | "__pycache__" | ".pytest_cache"
        | ".mypy_cache" | ".ruff_cache" | ".parcel-cache" | ".zig-cache" | ".ccache" | "ccache"
        | "sccache" | "thumbnails" | "GPUCache" | "Code Cache" | "ShaderCache" => {
            Some(FootprintCategory::Caches)
        }
        ".docker" | "docker" | "containers" | "podman" | ".colima" | ".orbstack" | "OrbStack"
        | "VirtualBox VMs" | "Parallels" | "libvirt" | "qemu" | ".vagrant.d" | "CoreSimulator"
        | "multipass" => Some(FootprintCategory::ContainersAndVms),
        ".git" | ".hg" | ".svn" | ".jj" | ".pijul" => Some(FootprintCategory::VersionControl),
        "logs" | "Logs" | "log" | "DiagnosticReports" | "CrashReporter" | "coredump"
        | "journal" | "Crashpad" | "minidumps" => Some(FootprintCategory::LogsAndCrashData),
        "Downloads" | "Movies" | "Videos" | "Pictures" | "Photos" | "Music" | "Podcasts"
        | "Recordings" | "Screenshots" | "Archives" => Some(FootprintCategory::MediaAndArchives),
        "flatpak" | "snap" | "Homebrew" | "Cellar" | "Caskroom" | "Steam" | "steamapps"
        | "Applications" | ".nix-profile" => Some(FootprintCategory::AppOrPackageStore),
        _ => None,
    }
}

fn classify_file(name: &str) -> Option<FootprintCategory> {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    match ext.as_str() {
        "qcow2" | "vmdk" | "vdi" | "vhd" | "vhdx" | "ova" | "ovf" | "img" => {
            Some(FootprintCategory::ContainersAndVms)
        }
        "log" | "dmp" | "crash" | "ips" => Some(FootprintCategory::LogsAndCrashData),
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "7z" | "rar" | "iso" | "dmg"
        | "pkg" | "deb" | "rpm" | "appimage" | "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v"
        | "flv" | "wmv" | "mp3" | "flac" | "wav" | "aiff" | "m4a" | "ogg" | "raw" | "cr2"
        | "nef" | "arw" | "dng" | "psd" | "blend" => Some(FootprintCategory::MediaAndArchives),
        _ => None,
    }
}
