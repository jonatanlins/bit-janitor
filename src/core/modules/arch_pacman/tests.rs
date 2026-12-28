use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::types::{ActionStatus, OptInKind, RetentionPolicy};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

#[test]
fn parses_paccache_dry_run_and_pacman_installed_sizes() {
    assert_eq!(
        ArchPacmanModule::parse_paccache_dry_run("==> no candidate packages found for pruning\n"),
        Some((0, 0))
    );
    assert_eq!(
        ArchPacmanModule::parse_paccache_dry_run(
            "==> finished dry run: 14 candidates (disk space saved: 412.35 MiB)\n"
        ),
        Some((14, (412.35 * 1024.0 * 1024.0_f64).round() as u64))
    );

    let qi = "\
Name            : foo
Installed Size  : 10.00 MiB

Name            : bar
Installed Size  : 512.00 KiB
";
    assert_eq!(
        ArchPacmanModule::parse_pacman_installed_sizes(qi),
        10 * 1024 * 1024 + 512 * 1024
    );
}

#[test]
fn validates_arch_package_names_strictly() {
    assert!(ArchPacmanModule::is_valid_arch_pkg_name("linux-zen"));
    assert!(ArchPacmanModule::is_valid_arch_pkg_name("libstdc++5"));
    assert!(ArchPacmanModule::is_valid_arch_pkg_name("python-gobject"));
    assert!(ArchPacmanModule::is_valid_arch_pkg_name("pkg@1.0"));
    assert!(!ArchPacmanModule::is_valid_arch_pkg_name(""));
    assert!(!ArchPacmanModule::is_valid_arch_pkg_name("-malicious-flag"));
    assert!(!ArchPacmanModule::is_valid_arch_pkg_name("foo/bar"));
    assert!(!ArchPacmanModule::is_valid_arch_pkg_name("foo;rm"));
}

#[test]
fn clamps_keep_zero_warns_when_paccache_missing_and_never_wipes_pacman_cache_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let pkg_dir = home.join("var_cache_pacman_pkg");
    fs::create_dir_all(&pkg_dir).unwrap();
    let pkg_tar = pkg_dir.join("linux-6.12.tar.zst");
    fs::write(&pkg_tar, vec![0u8; 8192]).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command_status(
                "pacman",
                &["-Qtdq"],
                CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: String::new(),
                },
            ),
    );

    let mut ctx = ScanContext::for_home(runner.clone(), home);
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(0),
        older_than_days: None,
    };
    let module = ArchPacmanModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.items.is_empty());
    assert!(scan.warnings.iter().any(|w| w.contains("Clamped Pacman")));
    assert!(scan.warnings.iter().any(|w| w.contains("pacman-contrib")));

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert!(
        pkg_tar.exists(),
        "must never touch /var/cache/pacman/pkg without paccache"
    );
    assert!(runner.recorded_privileged_batches().is_empty());
}

#[test]
fn cleans_paccache_aur_caches_preserving_vcs_and_devel_and_keeps_orphans_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let yay_dir = home.join(".cache/yay");
    let paru_dir = home.join(".cache/paru");
    fs::create_dir_all(yay_dir.join("pkg-git/src")).unwrap();
    fs::create_dir_all(paru_dir.join("clone/foo")).unwrap();
    let yay_vcs = yay_dir.join("vcs.json");
    let yay_pkg = yay_dir.join("pkg-git/src/archive.tar.zst");
    let paru_devel = paru_dir.join("devel.toml");
    let paru_pkg = paru_dir.join("clone/foo/pkg.zst");
    fs::write(&yay_vcs, b"{}").unwrap();
    fs::write(&yay_pkg, vec![0u8; 4096]).unwrap();
    fs::write(&paru_devel, b"[devel]").unwrap();
    fs::write(&paru_pkg, vec![0u8; 2048]).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command(
                "paccache",
                &["-d", "-k", "2"],
                Ok(CommandOutput::ok(
                    "==> finished dry run: 5 candidates (disk space saved: 100.0 MiB)\n",
                )),
            )
            .on_command(
                "paccache",
                &["-d", "-u", "-k", "0"],
                Ok(CommandOutput::ok(
                    "==> no candidate packages found for pruning\n",
                )),
            )
            .on_command(
                "pacman",
                &["-Qtdq"],
                Ok(CommandOutput::ok("orphan-one\n-badflag\norphan-two\n")),
            )
            .on_command(
                "pacman",
                &["-Qi", "orphan-one", "orphan-two"],
                Ok(CommandOutput::ok("Installed Size : 4.00 MiB\n")),
            ),
    );

    let mut ctx = ScanContext::for_home(runner.clone(), home);
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(2),
        older_than_days: None,
    };
    let module = ArchPacmanModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("invalid package token"))
    );

    let orphan = scan
        .items
        .iter()
        .find(|i| i.id == "arch_pacman:orphans")
        .expect("orphan item");
    assert_eq!(orphan.risk_level, RiskLevel::Caution);
    assert!(!orphan.selected_by_default);
    assert_eq!(orphan.size_bytes, 4 * 1024 * 1024);

    // Default clean: runs paccache -r -k 2 + clears yay/paru (preserving vcs.json/devel.toml), skips orphans
    let clean_default = module
        .clean(&CleanContext::new(ctx.clone()), false)
        .expect("clean");
    assert!(clean_default.errors.is_empty());
    assert!(yay_vcs.exists());
    assert!(!yay_pkg.exists());
    assert!(paru_devel.exists());
    assert!(!paru_pkg.exists());
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 1);
    assert_eq!(batches[0][0].args, vec!["-r", "-k", "2"]);

    // Opt-in orphans clean
    let optin_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::PacmanOrphans);
    let clean_optin = module.clean(&optin_ctx, false).expect("optin clean");
    assert!(clean_optin.errors.is_empty());
    let batches2 = runner.recorded_privileged_batches();
    assert_eq!(batches2.len(), 2);
    assert!(
        batches2[1].iter().any(|c| c.program == "pacman"
            && c.args == ["-Rns", "--noconfirm", "orphan-one", "orphan-two"])
    );
}

#[test]
fn refuses_symlinked_aur_cache_dir() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let real = dir.path().join("outside");
    fs::create_dir_all(home.join(".cache")).unwrap();
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("keep.txt"), b"safe").unwrap();
    symlink(&real, home.join(".cache/yay")).unwrap();

    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), home);
    let scan = ArchPacmanModule::new().scan(&ctx).expect("scan");
    assert!(!scan.items.iter().any(|i| i.id == "arch_pacman:aur_yay"));
    assert!(!scan.warnings.is_empty());
    assert!(real.join("keep.txt").exists());
}

#[test]
fn ignores_stdout_when_pacman_orphan_query_exits_nonzero() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command_status(
                "pacman",
                &["-Qtdq"],
                CommandOutput {
                    status_code: 2,
                    stdout: "glibc\nbase\n".to_string(),
                    stderr: String::new(),
                },
            ),
    );
    let ctx = ScanContext::for_home(runner, dir.path().join("home"));
    let scan = ArchPacmanModule::new().scan(&ctx).expect("scan");
    assert!(!scan.items.iter().any(|i| i.id == "arch_pacman:orphans"));
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("exited with status 2"))
    );
}

#[test]
fn orphan_clean_reuses_scanned_list_and_records_failure_when_cached_requery_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command(
                "pacman",
                &["-Qtdq"],
                Ok(CommandOutput::ok("orphan-a\norphan-b\n")),
            )
            .on_command_status(
                "pacman",
                &["-Qi", "orphan-a", "orphan-b"],
                CommandOutput {
                    status_code: 1,
                    stdout: String::new(),
                    stderr: "database locked".to_string(),
                },
            ),
    );
    let ctx = ScanContext::for_home(runner.clone(), dir.path().join("home"));
    let module = ArchPacmanModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.warnings.iter().any(|w| w.contains("pacman -Qi")));

    // Clean without cached scan reuses scanned orphan list (only 1 pacman -Qtdq call)
    let clean_ctx = CleanContext::new(ctx.clone()).with_opt_in(OptInKind::PacmanOrphans);
    let report = module.clean(&clean_ctx, false).expect("clean");
    assert!(report.errors.is_empty());
    let qtdq_calls = runner
        .recorded_commands()
        .into_iter()
        .filter(|(p, a)| p == "pacman" && a == &["-Qtdq"])
        .count();
    assert_eq!(qtdq_calls, 2); // 1 from explicit scan above + 1 from clean

    // Cached scan with failing pacman -Qtdq records ActionStatus::Failed instead of omitting item
    let fail_runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command_status(
                "pacman",
                &["-Qtdq"],
                CommandOutput {
                    status_code: 2,
                    stdout: String::new(),
                    stderr: "db corrupt".to_string(),
                },
            ),
    );
    let mut fail_ctx = ScanContext::for_home(fail_runner, dir.path().join("home"));
    fail_ctx.policy = ctx.policy;
    let fail_clean_ctx = CleanContext::new(fail_ctx)
        .with_opt_in(OptInKind::PacmanOrphans)
        .with_cached_scans(vec![scan]);
    let fail_report = module.clean(&fail_clean_ctx, false).expect("fail clean");
    assert_eq!(fail_report.actions.len(), 1);
    assert!(matches!(
        fail_report.actions[0].status,
        ActionStatus::Failed(_)
    ));
}
