use super::*;
use crate::core::command::{HostPlatform, MockCommandRunner};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

#[test]
fn parses_os_release_with_comments_quotes_and_escapes() {
    let raw = r#"
# Comment line
NAME="Fedora Linux"
ID=fedora
VERSION_ID=41
VARIANT_ID="silverblue"
PRETTY_NAME="Fedora Linux 41 (Silverblue \"Rawhide\" \\ \$test)"
ID_LIKE='rhel fedora'
EMPTY=
"#;
    let parsed = OsReleaseInfo::parse(raw);
    assert_eq!(parsed.id.as_deref(), Some("fedora"));
    assert_eq!(parsed.id_like, vec!["rhel", "fedora"]);
    assert_eq!(parsed.variant_id.as_deref(), Some("silverblue"));
    assert_eq!(
        parsed.pretty_name.as_deref(),
        Some(r#"Fedora Linux 41 (Silverblue "Rawhide" \ $test)"#)
    );
}

#[test]
fn classifies_primary_distros_and_id_like_derivatives() {
    assert_eq!(
        OsReleaseInfo::parse("ID=nixos").classify_distro(),
        LinuxDistro::NixOs
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=fedora").classify_distro(),
        LinuxDistro::Fedora
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=bazzite\nID_LIKE=fedora").classify_distro(),
        LinuxDistro::Fedora
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=custom-rpm\nID_LIKE=\"rhel centos\"").classify_distro(),
        LinuxDistro::Fedora
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=arch").classify_distro(),
        LinuxDistro::Arch
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=cachyos\nID_LIKE=arch").classify_distro(),
        LinuxDistro::Arch
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=endeavouros").classify_distro(),
        LinuxDistro::Arch
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"")
            .classify_distro(),
        LinuxDistro::OpenSuse
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=custom-suse\nID_LIKE=suse").classify_distro(),
        LinuxDistro::OpenSuse
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=ubuntu\nID_LIKE=debian").classify_distro(),
        LinuxDistro::DebianUbuntu
    );
    assert_eq!(
        OsReleaseInfo::parse("ID=alpine").classify_distro(),
        LinuxDistro::Other
    );
    assert_eq!(
        OsReleaseInfo::parse("").classify_distro(),
        LinuxDistro::Other
    );
}

#[test]
fn detects_capabilities_across_nixos_fedora_silverblue_arch_tumbleweed_and_macos() {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Fedora Silverblue with Flatpak + systemd coredumps + ostree-booted
    let sb_home = dir.path().join("silverblue");
    let sb_paths = HostPaths::for_home(HostPlatform::Linux, sb_home);
    fs::create_dir_all(sb_paths.ostree_booted_path.parent().unwrap()).unwrap();
    fs::write(&sb_paths.ostree_booted_path, b"").unwrap();
    fs::create_dir_all(&sb_paths.coredump_dir).unwrap();
    let sb_runner = MockCommandRunner::new().with_available_all(["rpm-ostree", "flatpak"]);
    let sb_caps = HostCapabilities::detect(
        HostPlatform::Linux,
        Some("ID=fedora\nVARIANT_ID=silverblue\nPRETTY_NAME=\"Fedora Linux 41 (Silverblue)\""),
        &sb_runner,
        &sb_paths,
    );
    assert_eq!(sb_caps.distro, Some(LinuxDistro::Fedora));
    assert!(sb_caps.is_ostree);
    assert!(sb_caps.has_rpm_ostree);
    assert!(sb_caps.has_flatpak);
    assert!(sb_caps.has_systemd_coredump);
    assert!(!sb_caps.has_nix);
    assert!(!sb_caps.has_homebrew);
    assert!(!sb_caps.has_xcode);

    // 2. Fedora Workstation (DNF5)
    let fed_home = dir.path().join("fedora");
    let fed_paths = HostPaths::for_home(HostPlatform::Linux, fed_home);
    let fed_runner = MockCommandRunner::new().with_available_all(["dnf5", "coredumpctl"]);
    let fed_caps = HostCapabilities::detect(
        HostPlatform::Linux,
        Some("ID=fedora\nPRETTY_NAME=\"Fedora Linux 41 (Workstation Edition)\""),
        &fed_runner,
        &fed_paths,
    );
    assert_eq!(fed_caps.distro, Some(LinuxDistro::Fedora));
    assert!(!fed_caps.is_ostree);
    assert!(fed_caps.has_dnf);
    assert!(fed_caps.has_systemd_coredump);
    assert!(!fed_caps.has_pacman);

    // 3. Arch Linux with pacman, paccache, and standalone Nix
    let arch_home = dir.path().join("arch");
    let arch_paths = HostPaths::for_home(HostPlatform::Linux, arch_home);
    fs::create_dir_all(&arch_paths.hm_profiles_dir).unwrap();
    symlink(
        "/nix/store/1111-hm",
        arch_paths.hm_profiles_dir.join("home-manager"),
    )
    .unwrap();
    let arch_runner =
        MockCommandRunner::new().with_available_all(["pacman", "paccache", "coredumpctl"]);
    let arch_caps = HostCapabilities::detect(
        HostPlatform::Linux,
        Some("ID=arch\nPRETTY_NAME=\"Arch Linux\""),
        &arch_runner,
        &arch_paths,
    );
    assert_eq!(arch_caps.distro, Some(LinuxDistro::Arch));
    assert!(arch_caps.has_pacman);
    assert!(arch_caps.has_paccache);
    assert!(arch_caps.has_nix);

    // 4. openSUSE Tumbleweed with zypper + snapper
    let suse_home = dir.path().join("tumbleweed");
    let suse_paths = HostPaths::for_home(HostPlatform::Linux, suse_home);
    let suse_runner = MockCommandRunner::new().with_available_all(["zypper", "snapper"]);
    let suse_caps = HostCapabilities::detect(
        HostPlatform::Linux,
        Some("ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\""),
        &suse_runner,
        &suse_paths,
    );
    assert_eq!(suse_caps.distro, Some(LinuxDistro::OpenSuse));
    assert!(suse_caps.has_zypper);
    assert!(suse_caps.has_snapper);
    assert!(!suse_caps.has_dnf);

    // 5. macOS gates Linux tools off and detects Homebrew/Xcode/tmutil
    let mac_home = dir.path().join("macos");
    let mac_paths = HostPaths::for_home(HostPlatform::MacOs, mac_home);
    fs::create_dir_all(&mac_paths.xcode_dir).unwrap();
    let mac_runner =
        MockCommandRunner::new().with_available_all(["brew", "tmutil", "dnf", "pacman", "flatpak"]);
    let mac_caps = HostCapabilities::detect(HostPlatform::MacOs, None, &mac_runner, &mac_paths);
    assert_eq!(mac_caps.platform, HostPlatform::MacOs);
    assert_eq!(mac_caps.distro, None);
    assert!(mac_caps.has_homebrew);
    assert!(mac_caps.has_xcode);
    assert!(mac_caps.has_tmutil);
    assert!(!mac_caps.has_dnf);
    assert!(!mac_caps.has_pacman);
    assert!(!mac_caps.has_flatpak);
    assert!(!mac_caps.has_systemd_coredump);
}

#[test]
fn resolves_xdg_dirs_per_spec() {
    let home = Path::new("/home/alice");

    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("/custom/cache")), home, ".cache"),
        PathBuf::from("/custom/cache")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("relative/cache")), home, ".cache"),
        home.join(".cache")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("")), home, ".cache"),
        home.join(".cache")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(None, home, ".local/share"),
        home.join(".local/share")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("/tmp/../etc")), home, ".cache"),
        home.join(".cache")
    );
}

#[test]
fn resolves_xdg_and_toolchain_env_dirs_with_safe_fallbacks() {
    let home = Path::new("/home/alice");
    let xdg_cache = Path::new("/fast-ssd/cache");

    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("/var/tmp/state")), home, ".local/state"),
        PathBuf::from("/var/tmp/state")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(Some(OsStr::new("/opt/cargo")), home, ".cargo"),
        PathBuf::from("/opt/cargo")
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(None, home, ".cargo"),
        home.join(".cargo")
    );

    assert_eq!(
        HostPaths::resolve_gopath(Some(OsStr::new("/work/go")), home),
        PathBuf::from("/work/go")
    );
    assert_eq!(
        HostPaths::resolve_gopath(Some(OsStr::new("rel:/first/go:/second/go")), home),
        PathBuf::from("/first/go")
    );
    assert_eq!(
        HostPaths::resolve_gopath(Some(OsStr::new("relative/go:/../traversal")), home),
        home.join("go")
    );
    assert_eq!(
        HostPaths::resolve_gopath(Some(OsStr::new("")), home),
        home.join("go")
    );
    assert_eq!(HostPaths::resolve_gopath(None, home), home.join("go"));

    assert_eq!(
        HostPaths::resolve_gocache(Some(OsStr::new("/fast/go-build")), xdg_cache),
        PathBuf::from("/fast/go-build")
    );
    assert_eq!(
        HostPaths::resolve_gocache(Some(OsStr::new("off")), xdg_cache),
        xdg_cache.join("go-build")
    );
    assert_eq!(
        HostPaths::resolve_gocache(Some(OsStr::new("/tmp/../go")), xdg_cache),
        xdg_cache.join("go-build")
    );
    assert_eq!(
        HostPaths::resolve_gocache(None, xdg_cache),
        xdg_cache.join("go-build")
    );

    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/tmp/npm-cache"))),
        Some(PathBuf::from("/tmp/npm-cache"))
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("relative-npm"))),
        None
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/tmp/../npm"))),
        None
    );
    assert_eq!(HostPaths::resolve_optional_abs_dir(None), None);
}

#[test]
fn resolves_macos_gocache_and_tmp_dirs_safely() {
    let mac_home = Path::new("/Users/alice");
    let xdg_cache = Path::new("/Users/alice/.cache");

    assert_eq!(
        HostPaths::resolve_gocache_for_platform(None, mac_home, xdg_cache, HostPlatform::MacOs),
        PathBuf::from("/Users/alice/Library/Caches/go-build")
    );
    assert_eq!(
        HostPaths::resolve_gocache_for_platform(
            Some(OsStr::new("/fast/go-build")),
            mac_home,
            xdg_cache,
            HostPlatform::MacOs
        ),
        PathBuf::from("/fast/go-build")
    );
    assert_eq!(
        HostPaths::resolve_gocache_for_platform(None, mac_home, xdg_cache, HostPlatform::Linux),
        PathBuf::from("/Users/alice/.cache/go-build")
    );

    let dirs = HostPaths::resolve_tmp_dirs(
        HostPlatform::MacOs,
        Some(OsStr::new("/var/folders/ab/cdef/T/")),
        mac_home,
    );
    assert_eq!(
        dirs,
        vec![
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/var/folders/ab/cdef/T"),
        ]
    );

    let dedup_tmp =
        HostPaths::resolve_tmp_dirs(HostPlatform::MacOs, Some(OsStr::new("/tmp/")), mac_home);
    assert_eq!(
        dedup_tmp,
        vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
    );

    for unsafe_tmp in ["/", "/Users/alice", "/Users/alice/Library", "/var/folders"] {
        let safe = HostPaths::resolve_tmp_dirs(
            HostPlatform::MacOs,
            Some(OsStr::new(unsafe_tmp)),
            mac_home,
        );
        assert_eq!(
            safe,
            vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")],
            "unsafe TMPDIR `{unsafe_tmp}` must not be added"
        );
    }

    let linux_dirs = HostPaths::resolve_tmp_dirs(
        HostPlatform::Linux,
        Some(OsStr::new("/var/folders/ab/cdef/T")),
        mac_home,
    );
    assert_eq!(
        linux_dirs,
        vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")]
    );
}

#[test]
fn validates_usernames_and_preserves_real_system_paths_in_fallback_defaults() {
    assert_eq!(
        HostPaths::resolve_safe_username(Some("alice")),
        Some("alice".to_string())
    );
    assert_eq!(HostPaths::resolve_safe_username(Some("")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some(".")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some("..")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some("../system")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some("alice/bob")), None);

    let fallback = HostPaths::system_defaults(HostPlatform::Linux);
    assert_eq!(fallback.xdg_config_home, None);
    assert_eq!(fallback.nix_store_dir, PathBuf::from("/nix/store"));
    assert_eq!(
        fallback.system_profiles_dir,
        PathBuf::from("/nix/var/nix/profiles")
    );
    assert_eq!(
        fallback.coredump_dir,
        PathBuf::from("/var/lib/systemd/coredump")
    );
    assert_eq!(
        fallback.ostree_booted_path,
        PathBuf::from("/run/ostree-booted")
    );

    let home_paths = HostPaths::for_home(HostPlatform::Linux, PathBuf::from("/home/alice"));
    assert_eq!(
        home_paths.xdg_config_home,
        Some(PathBuf::from("/home/alice/.config"))
    );
    assert_eq!(
        HostPaths::resolve_xdg_dir(
            Some(OsStr::new("/custom/config")),
            Path::new("/home/alice"),
            ".config"
        ),
        PathBuf::from("/custom/config")
    );
}
