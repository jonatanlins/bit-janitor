//! Frozen black-box characterization tests locking current observable behavior
//! across CLI, Core Engine, Safety Guards, Privilege Escalation, Platform Detection,
//! Cleaner Modules, Session/Selection, and GUI state transitions.
//!
//! Per the Safe Codebase Refactor protocol, do NOT modify test assertions in this
//! file during Phases 2–6. Any failure here indicates unintended behavior drift.

use bit_janitor::cli::{self, CleanArgs, Cli, CliRuntime, Commands, ElevatorArg};
use bit_janitor::core::Engine;
use bit_janitor::core::cancel::CancelToken;
use bit_janitor::core::command::{
    CommandRunner, CommandSpec, EffectiveEscalator, HostPlatform, MockCommandRunner, PkexecStatus,
    PrivilegeEscalator,
};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::format::{checked_cutoff_days, format_bytes, parse_human_size};
use bit_janitor::core::modules::{
    ApfsSnapshotsModule, ArchPacmanModule, ContainersModule, CoredumpsModule, FedoraDnfModule,
    FlatpakModule, GenerationsModule, HomebrewModule, NixStoreModule, OpenSuseZypperModule,
    SnapperModule, SystemTempModule, XcodeModule,
};
use bit_janitor::core::platform::{HostCapabilities, HostPaths, LinuxDistro, OsReleaseInfo};
use bit_janitor::core::privilege::{
    EscalationEnvironment, PrivilegedTaskOutcome, build_osascript_resilient_script,
    build_resilient_privileged_batch_script, classify_osascript_failure, classify_pkexec_failure,
    classify_run0_failure, classify_sudo_failure, escape_applescript_string,
    parse_resilient_privileged_batch_output, resolve_effective_escalator, shell_quote,
};
use bit_janitor::core::safety::{
    DirInspectOutcome, assert_safe_direct_delete, assert_safe_user_clean_dir,
    inspect_user_clean_dir_cancellable, resolve_safe_user_clean_dirs,
    safe_remove_dir_contents_filtered,
};
use bit_janitor::core::selection::CleanupSelection;
use bit_janitor::core::session::{ModuleCleanSession, PendingAction};
use bit_janitor::core::sys::DiskUsage;
use bit_janitor::core::types::{
    ActionStatus, CleanContext, CleanReport, CleanerModule, ItemSelection, ModuleCategory,
    OptInKind, PrivilegedTask, RetentionMode, RetentionPolicy, RiskLevel, ScanContext, ScanItem,
    ScanReport,
};
use chrono::{TimeZone, Utc};
use clap::Parser;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, bytes).expect("write file");
}

fn make_cli_runtime(
    home: &Path,
    runner: Arc<dyn CommandRunner>,
    caps: HostCapabilities,
    policy: bit_janitor::core::types::ScanPolicy,
) -> CliRuntime {
    let mut scan_ctx = match caps.platform {
        HostPlatform::Linux => ScanContext::for_home(runner, home.to_path_buf()),
        HostPlatform::MacOs => ScanContext::for_macos_home(runner, home.to_path_buf()),
    };
    scan_ctx.capabilities = caps;
    scan_ctx.policy = policy;
    CliRuntime {
        disk_usage: Some(DiskUsage {
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 40 * 1024 * 1024 * 1024,
            used_bytes: 60 * 1024 * 1024 * 1024,
        }),
        scan_ctx,
    }
}

// ---------------------------------------------------------------------------
// 1. CLI Command Parsing, Execution, Output Schemas, and Error Contracts
// ---------------------------------------------------------------------------

#[test]
fn cli_modules_human_and_json_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut caps = HostCapabilities::linux(LinuxDistro::Fedora);
    caps.has_dnf = true;
    caps.has_flatpak = true;
    caps.is_ostree = true;

    // Default (active-only) human output
    let parsed = Cli::try_parse_from(["bit-janitor", "modules"]).expect("parse modules");
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    let caps_clone = caps.clone();
    cli::run_with(
        parsed.command.unwrap(),
        move |_elev, _json, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                caps_clone,
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect("modules human");
    let human = String::from_utf8(stdout).expect("utf8");
    assert!(human.contains("BitJanitor — Cleaner Modules"));
    assert!(human.contains("Host: Fedora (Nix: no, ostree: yes)"));
    assert!(human.contains("Scope: active on this host (6; pass --all for full catalog)"));
    assert!(human.contains("Fedora Packages (DNF / rpm-ostree) (fedora_dnf) [root]"));
    assert!(human.contains("Flatpak Unused Runtimes (flatpak)"));
    assert!(!human.contains("(homebrew)"));

    // --all --json output schema
    let parsed_json =
        Cli::try_parse_from(["bit-janitor", "modules", "--all", "--json"]).expect("parse");
    let mut stdout_json = Vec::new();
    let home = dir.path().to_path_buf();
    let caps_clone = caps.clone();
    cli::run_with(
        parsed_json.command.unwrap(),
        move |_elev, _json, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                caps_clone,
                policy,
            ))
        },
        &mut stdin,
        &mut stdout_json,
    )
    .expect("modules json");
    let val: serde_json::Value = serde_json::from_slice(&stdout_json).expect("valid json");
    assert_eq!(val["capabilities"]["distro"], "fedora");
    assert_eq!(val["capabilities"]["is_ostree"], true);
    let mods = val["modules"].as_array().expect("modules array");
    assert_eq!(mods.len(), 16);
    let active_count = mods
        .iter()
        .filter(|m| m["active_on_host"] == serde_json::Value::Bool(true))
        .count();
    assert_eq!(active_count, 6);
    for key in [
        "id",
        "short_name",
        "name",
        "category",
        "risk_level",
        "requires_root",
        "retention_mode",
        "active_on_host",
        "description",
    ] {
        assert!(mods[0].get(key).is_some(), "missing JSON key `{key}`");
    }
}

#[test]
fn cli_scan_validates_policy_and_module_filters_and_renders_outputs() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_file(&dir.path().join(".cache/nix/eval.sqlite"), &[b'a'; 2048]);

    // Invalid journal sizes must fail before running modules
    for bad_size in ["", "   ", "-5M", "0M", "10 MB", "not-a-size"] {
        let arg = format!("--journal-size={bad_size}");
        let parsed = Cli::try_parse_from(["bit-janitor", "scan", &arg]).expect("clap parse");
        let mut stdin = Cursor::new(Vec::<u8>::new());
        let mut stdout = Vec::new();
        let home = dir.path().to_path_buf();
        let err = cli::run_with(
            parsed.command.unwrap(),
            move |_e, _j, policy| {
                Ok(make_cli_runtime(
                    &home,
                    Arc::new(MockCommandRunner::new()),
                    HostCapabilities::linux(LinuxDistro::Other),
                    policy,
                ))
            },
            &mut stdin,
            &mut stdout,
        )
        .expect_err("expected invalid journal size error");
        assert!(
            matches!(err, CleanerError::InvalidConfig(ref m) if m.contains("--journal-size")),
            "unexpected error for `{bad_size}`: {err}"
        );
    }

    // Inactive module vs unknown module filter errors
    let inactive_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "-m", "homebrew"]).expect("parse");
    let mut stdin = Cursor::new(Vec::<u8>::new());
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    let inactive_err = cli::run_with(
        inactive_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect_err("inactive module must error");
    assert!(
        matches!(inactive_err, CleanerError::InvalidConfig(ref m) if m.contains("not active on this host"))
    );

    let unknown_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "-m", "does_not_exist"]).expect("parse");
    let home = dir.path().to_path_buf();
    let unknown_err = cli::run_with(
        unknown_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect_err("unknown module must error");
    assert!(
        matches!(unknown_err, CleanerError::InvalidConfig(ref m) if m.contains("unknown module"))
    );

    // Valid JSON scan with --module dev_caches
    let json_cmd =
        Cli::try_parse_from(["bit-janitor", "scan", "--json", "-m", "dev_caches"]).expect("parse");
    let mut json_out = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        json_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut json_out,
    )
    .expect("scan json");
    let val: serde_json::Value = serde_json::from_slice(&json_out).expect("json");
    assert_eq!(val["total_reclaimable_bytes"], 2048);
    assert!(val["disk_usage"]["total_bytes"].as_u64().unwrap() > 0);
    assert_eq!(val["reports"].as_array().unwrap().len(), 1);
    assert_eq!(val["reports"][0]["module_id"], "dev_caches");
}

#[test]
fn cli_clean_confirmation_dry_run_yes_json_and_error_exit_contract() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache_file = dir.path().join(".cache/nix/cache.bin");
    write_file(&cache_file, &[b'z'; 1024]);

    // 1. Dry-run skips confirmation prompt and preserves file
    let dry_cmd = Cli::try_parse_from(["bit-janitor", "clean", "--dry-run", "-m", "dev_caches"])
        .expect("parse");
    let mut stdin = Cursor::new(b"" as &[u8]);
    let mut stdout = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        dry_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin,
        &mut stdout,
    )
    .expect("dry-run clean");
    let rendered = String::from_utf8(stdout).expect("utf8");
    assert!(rendered.contains("BitJanitor — Dry-Run Preview (no changes made)"));
    assert!(rendered.contains("[DRY-RUN]"));
    assert!(cache_file.exists());

    // 2. Interactive decline aborts cleanly without deleting file
    let abort_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_no = Cursor::new(b"n\n" as &[u8]);
    let mut stdout_no = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        abort_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_no,
        &mut stdout_no,
    )
    .expect("abort returns Ok");
    let abort_txt = String::from_utf8(stdout_no).expect("utf8");
    assert!(abort_txt.contains("Proceed? [y/N]: "));
    assert!(abort_txt.contains("Aborted."));
    assert!(cache_file.exists());

    // 3. Interactive confirm ("yes") deletes file and prints Clean Summary
    let confirm_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_yes = Cursor::new(b"yes\n" as &[u8]);
    let mut stdout_yes = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        confirm_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_yes,
        &mut stdout_yes,
    )
    .expect("confirmed clean");
    let confirm_txt = String::from_utf8(stdout_yes).expect("utf8");
    assert!(confirm_txt.contains("BitJanitor — Clean Summary"));
    assert!(confirm_txt.contains("[CLEANED]"));
    assert!(!cache_file.exists());

    // 4. Empty clean without --yes prints "Nothing to clean."
    let empty_cmd = Cli::try_parse_from(["bit-janitor", "clean", "-m", "dev_caches"]).expect("p");
    let mut stdin_empty = Cursor::new(b"" as &[u8]);
    let mut stdout_empty = Vec::new();
    let home = dir.path().to_path_buf();
    cli::run_with(
        empty_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                Arc::new(MockCommandRunner::new()),
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut stdin_empty,
        &mut stdout_empty,
    )
    .expect("nothing to clean returns Ok");
    assert_eq!(
        String::from_utf8(stdout_empty).expect("utf8").trim(),
        "Nothing to clean."
    );

    // 5. All 7 opt-in flags + ElevatorArg mapping
    let all_flags = Cli::try_parse_from([
        "bit-janitor",
        "clean",
        "--include-volumes",
        "--optimise-store",
        "--include-autoremove",
        "--include-orphans",
        "--include-xcode-archives",
        "--include-apfs-snapshots",
        "--include-ostree-rollback",
        "--elevator",
        "run0",
    ])
    .expect("parse all flags");
    let Commands::Clean(clean_args) = all_flags.command.unwrap() else {
        panic!("expected Clean command");
    };
    let opt_ins = clean_args.opt_ins();
    assert_eq!(opt_ins.len(), 7);
    for kind in [
        OptInKind::ContainerVolumes,
        OptInKind::NixStoreOptimise,
        OptInKind::DnfAutoremove,
        OptInKind::PacmanOrphans,
        OptInKind::XcodeArchives,
        OptInKind::ApfsSnapshots,
        OptInKind::OstreeRollback,
    ] {
        assert!(opt_ins.contains(&kind));
    }
    assert_eq!(
        PrivilegeEscalator::from(clean_args.elevator),
        PrivilegeEscalator::Run0
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Auto),
        PrivilegeEscalator::Auto
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Pkexec),
        PrivilegeEscalator::Pkexec
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Osascript),
        PrivilegeEscalator::Osascript
    );
    assert_eq!(
        PrivilegeEscalator::from(ElevatorArg::Sudo),
        PrivilegeEscalator::Sudo
    );

    // 6. When a clean action fails, JSON is still written AND run_with returns CleanFailed
    let fail_file = dir.path().join(".cache/pip/wheel.whl");
    write_file(&fail_file, &[b'p'; 512]);
    let fail_cmd = Cli::try_parse_from([
        "bit-janitor",
        "clean",
        "--yes",
        "--json",
        "-m",
        "dev_caches",
    ])
    .expect("p");
    let failing_runner = Arc::new(MockCommandRunner::new().on_command(
        "pip",
        &["cache", "purge"],
        Err("pip purge boom".to_string()),
    ));
    let mut fail_out = Vec::new();
    let home = dir.path().to_path_buf();
    let err = cli::run_with(
        fail_cmd.command.unwrap(),
        move |_e, _j, policy| {
            Ok(make_cli_runtime(
                &home,
                failing_runner,
                HostCapabilities::linux(LinuxDistro::Other),
                policy,
            ))
        },
        &mut Cursor::new(b"" as &[u8]),
        &mut fail_out,
    )
    .expect_err("clean error must return Err");
    assert!(matches!(err, CleanerError::CleanFailed));
    let json_val: serde_json::Value = serde_json::from_slice(&fail_out).expect("json emitted");
    assert_eq!(json_val["dry_run"], false);
    assert!(
        !json_val["reports"][0]["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let _ = std::mem::size_of::<CleanArgs>();
}

// ---------------------------------------------------------------------------
// 2. Safety Guards & Filesystem Operations
// ---------------------------------------------------------------------------

#[test]
fn safety_guards_lock_forbidden_paths_symlinks_and_filtered_removal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home/alice");
    fs::create_dir_all(&home).unwrap();

    // Forbidden exact & prefix paths
    for forbidden in [
        "/",
        "/nix/store",
        "/nix/store/abc-pkg",
        "/nix/var/nix/profiles",
        "/nix/var/nix/profiles/system",
        "/var/lib/rpm/rpmdb.sqlite",
        "/var/lib/dnf/history.sqlite",
        "/var/lib/pacman/local",
        "/var/cache/pacman/pkg/foo.pkg.tar.zst",
        "/var/lib/flatpak/repo",
        "/var/cache/dnf",
        "/var/cache/libdnf5",
        "/var/cache/zypp",
        "/System/Library/CoreServices",
        "/System/Applications/Safari.app",
        "/tmp",
        "/var/tmp",
        "/private/tmp",
        "/root",
        "relative/path",
        "/tmp/foo/../bar",
    ] {
        assert!(
            matches!(
                assert_safe_direct_delete(Path::new(forbidden)),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected UnsafePath for `{forbidden}`"
        );
    }

    // Protected user home & subdirs
    assert!(assert_safe_user_clean_dir(&home, &home).is_err());
    assert!(assert_safe_user_clean_dir(home.parent().unwrap(), &home).is_err());
    for sub in [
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
    ] {
        assert!(
            assert_safe_user_clean_dir(&home.join(sub), &home).is_err(),
            "expected protected home subdir `~/{sub}` to fail"
        );
    }

    // Symlink pointing directly into /nix/store IS allowed (GC roots),
    // but a path whose parent traverses a symlink into /nix/store is forbidden.
    let gc_link = home.join("proj/result");
    fs::create_dir_all(gc_link.parent().unwrap()).unwrap();
    symlink("/nix/store/111-drv", &gc_link).unwrap();
    assert!(assert_safe_direct_delete(&gc_link).is_ok());

    let store_alias = home.join("sneaky_store");
    symlink("/nix/store", &store_alias).unwrap();
    assert!(assert_safe_direct_delete(&store_alias.join("child")).is_err());

    // safe_remove_dir_contents_filtered preserves kept file, handles read-only 0555 dir, rejects symlink root
    let cache = home.join(".cache/tool");
    write_file(&cache.join("keep.json"), b"keep");
    write_file(&cache.join("ro_dir/item.bin"), &[b'x'; 256]);
    fs::set_permissions(cache.join("ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();

    let freed = safe_remove_dir_contents_filtered(&cache, Some(&home), |name| {
        name == OsStr::new("keep.json")
    })
    .expect("filtered removal");
    assert_eq!(freed, 256);
    assert!(cache.join("keep.json").exists());
    assert!(!cache.join("ro_dir").exists());

    let sym_cache = home.join(".cache/sym_tool");
    symlink(&cache, &sym_cache).unwrap();
    assert!(safe_remove_dir_contents_filtered(&sym_cache, Some(&home), |_| false).is_err());

    // resolve_safe_user_clean_dirs deduplicates & warns on symlinks
    let mut warnings = Vec::new();
    let resolved = resolve_safe_user_clean_dirs(
        &[
            cache.clone(),
            cache.clone(),
            sym_cache.clone(),
            home.clone(),
        ],
        &home,
        "test",
        &mut warnings,
    );
    assert_eq!(resolved, vec![cache.clone()]);
    assert_eq!(warnings.len(), 2);

    // Cancelled inspection propagates Cancelled
    let cancelled = CancelToken::new();
    cancelled.cancel();
    assert!(matches!(
        inspect_user_clean_dir_cancellable(&cache, &home, "test", |_| false, &cancelled),
        Err(CleanerError::Cancelled)
    ));
    let ok_outcome = inspect_user_clean_dir_cancellable(
        &cache,
        &home,
        "test",
        |n| n == OsStr::new("keep.json"),
        &CancelToken::new(),
    )
    .expect("inspect");
    assert!(matches!(
        ok_outcome,
        DirInspectOutcome::Safe(ref info) if info.bytes == 0 && info.entry_count == 0
    ));
}

// ---------------------------------------------------------------------------
// 3. Privilege Escalation Matrix, Failure Classification, and Batch Framing
// ---------------------------------------------------------------------------

#[test]
fn privilege_resolution_matrix_and_classifiers_are_locked() {
    let linux_base = EscalationEnvironment {
        platform: HostPlatform::Linux,
        policy: PrivilegeEscalator::Auto,
        is_root: false,
        has_graphical_session: true,
        has_run0: true,
        pkexec_status: PkexecStatus::Usable,
        has_osascript: false,
        has_sudo: true,
    };

    // Linux Auto graphical: run0 -> pkexec -> sudo
    assert_eq!(
        resolve_effective_escalator(&linux_base).unwrap(),
        EffectiveEscalator::Run0
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_run0: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_run0: false,
            pkexec_status: PkexecStatus::NotSetuidRoot,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    // Linux Auto headless: sudo -> run0 -> pkexec
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_graphical_session: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_graphical_session: false,
            has_sudo: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Run0
    );
    // Already root always DirectRoot under Auto & Sudo
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            is_root: true,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::DirectRoot
    );
    // Polkit policy: run0 -> usable pkexec -> actionable errors
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Polkit,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Run0
    );
    let not_setuid_err = resolve_effective_escalator(&EscalationEnvironment {
        policy: PrivilegeEscalator::Polkit,
        has_run0: false,
        pkexec_status: PkexecStatus::NotSetuidRoot,
        ..linux_base
    })
    .unwrap_err();
    assert!(matches!(
        not_setuid_err,
        CleanerError::PrivilegeEscalationFailed { ref backend, ref reason, .. }
            if backend == "polkit" && reason.contains("setuid root")
    ));

    // macOS Auto & cross-OS rejections
    let mac_base = EscalationEnvironment {
        platform: HostPlatform::MacOs,
        policy: PrivilegeEscalator::Auto,
        is_root: false,
        has_graphical_session: true,
        has_run0: false,
        pkexec_status: PkexecStatus::Missing,
        has_osascript: true,
        has_sudo: true,
    };
    assert_eq!(
        resolve_effective_escalator(&mac_base).unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_sudo: false,
            ..mac_base
        })
        .unwrap(),
        EffectiveEscalator::Osascript
    );
    assert!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Run0,
            ..mac_base
        })
        .is_err()
    );
    assert!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Osascript,
            ..linux_base
        })
        .is_err()
    );

    // Classifiers
    let pk_setuid = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "/run/current-system/sw/bin/pkexec".to_string(),
        args: vec![],
        status: Some(127),
        stderr: "pkexec must be setuid root".to_string(),
    });
    assert!(matches!(
        pk_setuid,
        CleanerError::PrivilegeEscalationFailed { ref backend, ref reason, .. }
            if backend == "pkexec" && reason == "pkexec must be setuid root"
    ));

    let run0_cancel = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "Authentication cancelled by user".to_string(),
    });
    assert!(matches!(
        run0_cancel,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: None, .. }
            if backend == "run0"
    ));

    let sudo_nopass = classify_sudo_failure(
        CleanerError::CommandFailed {
            program: "sudo".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "sudo: a password is required".to_string(),
        },
        HostPlatform::Linux,
    );
    assert!(matches!(
        sudo_nopass,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: Some(_), .. }
            if backend == "sudo"
    ));

    let osa_cancel = classify_osascript_failure(CleanerError::CommandFailed {
        program: "/usr/bin/osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "execution error: User canceled. (-128)".to_string(),
    });
    assert!(matches!(
        osa_cancel,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: None, .. }
            if backend == "osascript"
    ));

    // Quoting & resilient batch framing
    assert_eq!(shell_quote(""), "''");
    assert_eq!(shell_quote("/nix/store"), "/nix/store");
    assert_eq!(shell_quote("a'b c"), "'a'\\''b c'");
    assert!(escape_applescript_string("bad\0nul").is_err());
    assert!(escape_applescript_string("bad\x07bell").is_err());
    assert_eq!(
        escape_applescript_string("a\"b\\c\n\t").unwrap(),
        "a\\\"b\\\\c\\n\\t"
    );

    let tasks = vec![
        PrivilegedTask {
            module_id: "m1".into(),
            item_ids: vec!["m1:a".into()],
            description: "task 1".into(),
            estimated_bytes: 10,
            commands: vec![CommandSpec::new("echo", ["hello"], true)],
        },
        PrivilegedTask {
            module_id: "m2".into(),
            item_ids: vec!["m2:b".into()],
            description: "task 2".into(),
            estimated_bytes: 20,
            commands: vec![CommandSpec::new("false", Vec::<String>::new(), true)],
        },
    ];
    let script = build_resilient_privileged_batch_script(&tasks, "n42");
    assert!(script.contains("set -u"));
    assert!(script.contains("__BJ_n42_0_START__"));
    assert!(script.contains("__BJ_n42_1_END__"));
    let osa = build_osascript_resilient_script(&tasks, "n42").expect("osascript");
    assert!(osa.contains("with administrator privileges without altering line endings"));

    let fake_stdout = "__BJ_n42_0_START__\nhello\n\n__BJ_n42_0_END__:0\n__BJ_n42_1_START__\nboom\n\n__BJ_n42_1_END__:2\n";
    let outcomes = parse_resilient_privileged_batch_output(fake_stdout, 3, "n42");
    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0].exit_code, 0);
    assert_eq!(outcomes[0].output, "hello");
    assert_eq!(outcomes[1].exit_code, 2);
    assert_eq!(outcomes[1].output, "boom");
    assert_eq!(outcomes[2].exit_code, -1);
}

// ---------------------------------------------------------------------------
// 4. Platform Detection, Capabilities, Registry, Session, and Selection
// ---------------------------------------------------------------------------

#[test]
fn platform_detection_and_capability_registry_contract() {
    let osr = OsReleaseInfo::parse(
        r#"
# comment
ID="opensuse-tumbleweed"
ID_LIKE="opensuse suse"
PRETTY_NAME="openSUSE \"Tumbleweed\""
VARIANT_ID='desktop'
"#,
    );
    assert_eq!(osr.classify_distro(), LinuxDistro::OpenSuse);
    assert_eq!(osr.pretty_name.as_deref(), Some("openSUSE \"Tumbleweed\""));
    assert_eq!(osr.variant_id.as_deref(), Some("desktop"));

    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("relative/path"))),
        None
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/a/../b"))),
        None
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/opt/cache"))),
        Some(PathBuf::from("/opt/cache"))
    );
    assert_eq!(
        HostPaths::resolve_safe_username(Some("alice")),
        Some("alice".to_string())
    );
    assert_eq!(HostPaths::resolve_safe_username(Some("../root")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some("a/b")), None);

    // Exact 16-module catalog order
    let all_ids: Vec<&str> = Engine::all_modules()
        .modules()
        .iter()
        .map(|m| m.id())
        .collect();
    assert_eq!(
        all_ids,
        vec![
            "generations",
            "nix_store",
            "fedora_dnf",
            "arch_pacman",
            "opensuse_zypper",
            "snapper",
            "flatpak",
            "coredumps",
            "homebrew",
            "xcode",
            "apfs_snapshots",
            "macos_caches",
            "containers",
            "dev_caches",
            "system_temp",
            "trash",
        ]
    );
}

#[test]
fn selection_and_standalone_session_contract() {
    let report = ScanReport {
        module_id: "m".into(),
        module_name: "Mod".into(),
        module_description: "desc".into(),
        category: ModuleCategory::System,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Moderate,
        requires_root: true,
        available: true,
        unavailable_reason: None,
        items: vec![
            ScanItem {
                id: "m:safe".into(),
                title: "Safe item".into(),
                description: String::new(),
                path: None,
                size_bytes: 100,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            },
            ScanItem {
                id: "m:caution".into(),
                title: "Caution item".into(),
                description: String::new(),
                path: None,
                size_bytes: 300,
                size_estimated: true,
                risk_level: RiskLevel::Caution,
                selected_by_default: false,
                opt_in: Some(OptInKind::DnfAutoremove),
                requires_root: true,
            },
        ],
        warnings: vec![],
    };

    let mut sel = CleanupSelection::from_reports_with_selection(
        vec![report.clone()],
        &ItemSelection::default(),
    );
    assert_eq!(sel.summary().selected_bytes, 100);
    assert!(!sel.summary().has_caution);
    assert!(!sel.summary().requires_root);

    // toggle_category(true) skips Caution
    sel.clear_category("m");
    assert_eq!(sel.summary().selected_item_count, 0);
    sel.toggle_category("m", true);
    assert_eq!(sel.summary().selected_item_count, 1);
    assert!(!sel.is_item_selected("m", "m:caution"));

    // select_all_category includes Caution
    sel.select_all_category("m");
    let sum = sel.summary();
    assert_eq!(sum.selected_item_count, 2);
    assert_eq!(sum.selected_bytes, 400);
    assert!(sum.has_caution);
    assert!(sum.requires_root);
    assert_eq!(sum.caution_titles, vec!["Caution item".to_string()]);
    assert_eq!(
        sel.to_item_selection(),
        ItemSelection::Explicit(HashSet::from(["m:safe".into(), "m:caution".into()]))
    );

    // Standalone ModuleCleanSession privileged reconciliation
    struct StubMod;
    impl CleanerModule for StubMod {
        fn id(&self) -> &'static str {
            "stub"
        }
        fn name(&self) -> &'static str {
            "Stub"
        }
        fn description(&self) -> &'static str {
            "stub"
        }
        fn risk_level(&self) -> RiskLevel {
            RiskLevel::Safe
        }
        fn requires_root(&self) -> bool {
            true
        }
        fn scan(&self, _ctx: &ScanContext) -> bit_janitor::core::error::Result<ScanReport> {
            unreachable!()
        }
        fn clean(
            &self,
            _ctx: &CleanContext,
            _dry_run: bool,
        ) -> bit_janitor::core::error::Result<CleanReport> {
            unreachable!()
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(MockCommandRunner::new().on_privileged_tasks(|tasks| {
        assert_eq!(tasks.len(), 2);
        Ok(vec![
            PrivilegedTaskOutcome {
                task_index: 0,
                exit_code: 0,
                output: "done".into(),
            },
            PrivilegedTaskOutcome {
                task_index: 1,
                exit_code: 3,
                output: "failed".into(),
            },
        ])
    }));
    let ctx = CleanContext::new(ScanContext::for_home(runner, dir.path().to_path_buf()));
    let mut session = ModuleCleanSession::new(&StubMod, &ctx, false);
    session.submit_privileged(
        "ok task",
        vec![CommandSpec::new("true", Vec::<String>::new(), true)],
        vec![PendingAction {
            item_id: "stub:1".into(),
            description: "ok task".into(),
            bytes_reclaimed: 50,
            bytes_estimated: false,
        }],
        None,
    );
    session.submit_privileged(
        "bad task",
        vec![CommandSpec::new("false", Vec::<String>::new(), true)],
        vec![PendingAction {
            item_id: "stub:2".into(),
            description: "bad task".into(),
            bytes_reclaimed: 75,
            bytes_estimated: false,
        }],
        None,
    );
    let rep = session.finish();
    assert_eq!(rep.bytes_reclaimed, 50);
    assert_eq!(rep.actions[0].status, ActionStatus::Cleaned);
    assert!(matches!(rep.actions[1].status, ActionStatus::Failed(_)));
    assert_eq!(rep.errors.len(), 1);
}

// ---------------------------------------------------------------------------
// 5. Pure Formatters & Module Parsers Characterization
// ---------------------------------------------------------------------------

#[test]
fn pure_parsers_and_retention_logic_contract() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(1536), "1.5 KB");
    assert_eq!(parse_human_size("200M"), Some(200 * 1024 * 1024));
    assert_eq!(parse_human_size("13.92GB (58%)"), Some(13_920_000_000));
    assert_eq!(checked_cutoff_days(Utc::now(), u64::MAX), None);

    // Generations retention (keep=0 without current still preserves newest 1)
    let now = Utc.with_ymd_and_hms(2026, 12, 20, 0, 0, 0).unwrap();
    let gens = vec![
        bit_janitor::core::modules::generations::Generation {
            number: 1,
            path: PathBuf::from("/p/system-1-link"),
            target: PathBuf::from("/nix/store/1"),
            created_at: now - chrono::TimeDelta::days(30),
            is_current: false,
        },
        bit_janitor::core::modules::generations::Generation {
            number: 2,
            path: PathBuf::from("/p/system-2-link"),
            target: PathBuf::from("/nix/store/2"),
            created_at: now - chrono::TimeDelta::days(1),
            is_current: false,
        },
    ];
    let rem = GenerationsModule::select_removable_generations(
        &gens,
        &RetentionPolicy {
            keep_generations: Some(0),
            older_than_days: None,
        },
        now,
    );
    assert_eq!(rem.len(), 1);
    assert_eq!(rem[0].number, 1);

    assert_eq!(
        NixStoreModule::parse_nix_freed_bytes("10 store paths deleted, 2.0 MiB freed\n"),
        2 * 1024 * 1024
    );

    assert_eq!(
        SnapperModule::parse_csv_line("1,\"a, \"\"b\"\"\",yes"),
        vec!["1", "a, \"b\"", "yes"]
    );
    assert_eq!(
        SnapperModule::parse_btrfs_default_snapshot_id("ID 260 path @/.snapshots/42/snapshot"),
        Some(42)
    );
    let snaps = SnapperModule::parse_snapper_csv(
        "number,default,active,type,pre-number,date,used-space,description,userdata\n\
         0,no,no,single,,2026-01-01 00:00:00,0,current,\n\
         1,no,no,pre,,2026-01-02 00:00:00,100,zypp,important=no\n\
         2,no,no,post,1,2026-01-02 00:01:00,200,zypp,important=no\n\
         3,yes,yes,single,,2026-12-01 00:00:00,300,booted,important=yes\n",
    )
    .expect("snapper csv");
    let (units, clamped) = SnapperModule::select_removable_snapshot_units(
        &snaps,
        &RetentionPolicy {
            keep_generations: Some(0),
            older_than_days: None,
        },
        now,
    );
    assert!(clamped);
    assert_eq!(units.len(), 1);
    assert_eq!(units[0].numbers(), vec![1, 2]);

    assert_eq!(
        ArchPacmanModule::parse_paccache_dry_run(
            "==> finished dry run: 3 candidates (disk space saved: 10 MiB)"
        ),
        Some((3, 10 * 1024 * 1024))
    );
    assert!(ArchPacmanModule::is_valid_arch_pkg_name("lib32-mesa+git"));
    assert!(!ArchPacmanModule::is_valid_arch_pkg_name("--bad"));
    assert_eq!(
        ArchPacmanModule::parse_pacman_installed_sizes("Installed Size  : 2.00 MiB\n"),
        2 * 1024 * 1024
    );

    assert_eq!(
        FedoraDnfModule::parse_dnf_unneeded_output("Updating repos\nfoo\t1024\n-bad\t99\n"),
        vec![("foo".to_string(), 1024)]
    );
    assert_eq!(
        FedoraDnfModule::parse_rpm_ostree_deployments(r#"{"deployments":[{"booted":true}]}"#)
            .unwrap()
            .len(),
        1
    );

    assert_eq!(
        OpenSuseZypperModule::parse_zypper_purge_kernels_dry_run("Nothing to do.\n"),
        Some((0, 0))
    );
    assert_eq!(
        OpenSuseZypperModule::parse_rpm_kernel_surplus(
            "kernel-default\t1\t100\nkernel-default\t2\t200\nkernel-default\t3\t300\n"
        ),
        (1, 100)
    );

    assert_eq!(
        FlatpakModule::parse_flatpak_unused_output(" 1. org.freedesktop.Platform 23.08 r\n"),
        vec![("org.freedesktop.Platform".to_string(), "23.08".to_string())]
    );
    let fp_sizes =
        FlatpakModule::parse_flatpak_runtime_sizes("org.freedesktop.Platform\t23.08\t10 MB\n");
    assert_eq!(
        fp_sizes.get(&("org.freedesktop.Platform".into(), "23.08".into())),
        Some(&10_000_000)
    );

    assert_eq!(
        CoredumpsModule::parse_coredumpctl_list_summary(
            "Mon 2026-12-01 10:00:00 UTC 123 1000 1000 SIGSEGV present /usr/bin/a 5.0M\n\
             Mon 2026-12-01 10:01:00 UTC 124 1000 1000 SIGSEGV missing /usr/bin/b 5.0M\n"
        ),
        (1, 5 * 1024 * 1024)
    );

    let df_rows = ContainersModule::parse_system_df(
        r#"[{"Type":"Images","Reclaimable":"5MB","Size":"10MB","TotalCount":2}]"#,
    )
    .expect("df json");
    assert_eq!(df_rows.len(), 1);
    assert_eq!(df_rows[0].1, 5_000_000);

    assert_eq!(
        SystemTempModule::parse_journal_disk_usage(
            "Archived and active journals take up 256.0M in the file system."
        ),
        Some(256 * 1024 * 1024)
    );

    assert_eq!(
        HomebrewModule::parse_brew_cleanup_dry_run(
            "Would remove: /a\n==> This operation would free approximately 12MB of disk space.\n"
        ),
        (1, 12_000_000)
    );

    let sims = XcodeModule::parse_simctl_unavailable_json(
        r#"{"devices":{"iOS":[{"name":"iPhone","dataPath":"/tmp/sim"}]}}"#,
    )
    .expect("simctl");
    assert_eq!(
        sims,
        vec![("iPhone".into(), Some(PathBuf::from("/tmp/sim")))]
    );

    assert!(ApfsSnapshotsModule::is_valid_tm_snapshot_date(
        "2026-12-02-141522"
    ));
    assert!(!ApfsSnapshotsModule::is_valid_tm_snapshot_date(
        "2026-13-99-000000"
    ));
    assert_eq!(
        ApfsSnapshotsModule::parse_tmutil_local_snapshots(
            "com.apple.os.update-ABC\ncom.apple.TimeMachine.2026-12-02-141522.local\n"
        ),
        vec!["2026-12-02-141522".to_string()]
    );
}

// ---------------------------------------------------------------------------
// 6. GUI State Machine, Copy, and Icon Characterization (feature = "gui")
// ---------------------------------------------------------------------------

#[cfg(feature = "gui")]
#[test]
fn gui_app_state_transitions_and_copy_contract() {
    use bit_janitor::core::sys::VolumeInfo;
    use bit_janitor::gui::app::{
        App, AppPhase, LogCategory, LogFilter, Message, NavPage, ScanOutcome, ScanTaskResult,
    };
    use bit_janitor::gui::copy;

    let mut app = App {
        engine: Arc::new(Engine::for_capabilities(&HostCapabilities::nixos())),
        capabilities: HostCapabilities::nixos(),
        home_dir: Some(PathBuf::from("/home/alice")),
        active_page: NavPage::SmartScan,
        phase: AppPhase::Scanning,
        disk_usage: None,
        volume_info: VolumeInfo::default(),
        selection: CleanupSelection::empty(),
        keep_generations: 5,
        older_than_days: None,
        show_confirm_modal: false,
        show_close_during_clean_modal: false,
        active_scan_cancel: Some(CancelToken::new()),
        scan_id: 1,
        execution_logs: Vec::new(),
        log_filter: LogFilter::All,
        last_clean_summary: None,
        last_error: None,
        banner_dismissed: false,
        status_message: "Scanning...".into(),
        anim_phase: 0.0,
        last_frame: None,
    };

    // Stale scan_id is ignored
    let _ = app.update(Message::ScanFinished(999, ScanTaskResult::Cancelled));
    assert_eq!(app.phase, AppPhase::Scanning);

    // Active scan completion transitions to Idle and populates selection
    let sample_report = ScanReport {
        module_id: "dev_caches".into(),
        module_name: "Developer & User Caches".into(),
        module_description: "desc".into(),
        category: ModuleCategory::Developer,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Safe,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items: vec![ScanItem {
            id: "dev_caches:nix".into(),
            title: "Nix cache".into(),
            description: String::new(),
            path: Some(PathBuf::from("/home/alice/.cache/nix")),
            size_bytes: 2048,
            size_estimated: false,
            risk_level: RiskLevel::Safe,
            selected_by_default: true,
            opt_in: None,
            requires_root: false,
        }],
        warnings: vec![],
    };
    let _ = app.update(Message::ScanFinished(
        1,
        ScanTaskResult::Completed(ScanOutcome {
            disk_usage: None,
            volume_info: VolumeInfo::default(),
            reports: vec![sample_report],
        }),
    ));
    assert_eq!(app.phase, AppPhase::Idle);
    assert_eq!(app.selection.summary().selected_bytes, 2048);

    // Retention clamps [1, 50] and restarts scan immediately
    let _ = app.update(Message::AdjustKeepGenerations(-100));
    assert_eq!(app.keep_generations, 1);
    assert_eq!(app.phase, AppPhase::Scanning);
    let _ = app.update(Message::AdjustKeepGenerations(100));
    assert_eq!(app.keep_generations, 50);
    let _ = app.update(Message::AdjustOlderThanDays(Some(30)));
    assert_eq!(app.older_than_days, Some(30));
    app.phase = AppPhase::Idle;
    app.active_scan_cancel = None;

    // Modals and Escape precedence
    let _ = app.update(Message::OpenCleanModal);
    assert!(app.show_confirm_modal);
    app.phase = AppPhase::Cleaning;
    let _ = app.update(Message::CloseRequested(iced::window::Id::unique()));
    assert!(app.show_close_during_clean_modal);

    let esc = iced::event::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
        modified_key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
        physical_key: iced::keyboard::key::Physical::Code(iced::keyboard::key::Code::Escape),
        location: iced::keyboard::Location::Standard,
        modifiers: iced::keyboard::Modifiers::empty(),
        text: None,
        repeat: false,
    });
    // First Escape closes close-during-clean modal, leaving confirm modal open
    let _ = app.update(Message::Event(esc.clone()));
    assert!(!app.show_close_during_clean_modal);
    assert!(app.show_confirm_modal);
    // Second Escape closes confirm modal
    let _ = app.update(Message::Event(esc));
    assert!(!app.show_confirm_modal);

    // CleanFinished(Err) returns to Idle and records error + log
    let _ = app.update(Message::CleanFinished(Err("boom".into())));
    assert_eq!(app.phase, AppPhase::Idle);
    assert_eq!(app.last_error.as_deref(), Some("Clean failed: boom"));
    let _ = app.update(Message::DismissBanner);
    assert!(app.banner_dismissed);

    // Log cap at 2000 entries
    for idx in 0..2010 {
        app.push_log(LogCategory::Scan, false, format!("entry {idx}"));
    }
    assert_eq!(app.execution_logs.len(), 2000);
    let _ = app.update(Message::SetLogFilter(LogFilter::Errors));
    assert_eq!(app.log_filter, LogFilter::Errors);
    let _ = app.update(Message::ClearLogs);
    assert!(app.execution_logs.is_empty());

    // Navigation & Copy helpers
    let _ = app.update(Message::Navigate(NavPage::ExecutionLogs));
    assert_eq!(app.active_page, NavPage::ExecutionLogs);
    assert_eq!(copy::privilege_badge(HostPlatform::Linux), "Polkit");
    assert_eq!(copy::privilege_badge(HostPlatform::MacOs), "Admin");
    assert_eq!(
        copy::shorten_home_path(
            Path::new("/home/alice/.cache/nix"),
            Some(Path::new("/home/alice"))
        ),
        "~/.cache/nix"
    );
}
