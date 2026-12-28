use crate::common::write_sized_file;
use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandOutput, MockCommandRunner};
use bit_janitor::core::platform::{HostCapabilities, LinuxDistro};
use bit_janitor::core::types::{CleanContext, RetentionPolicy, ScanContext};
use std::fs;
use std::sync::Arc;

#[test]
fn cross_distro_linux_cleans_flatpak_and_coredumps_in_single_privileged_batch() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let coredump_dir = home.join("var_lib_systemd_coredump");
    fs::create_dir_all(&coredump_dir).unwrap();
    write_sized_file(&coredump_dir.join("core.app.1000.zst"), 8192);

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("flatpak")
            .on_command_status(
                "flatpak",
                &["uninstall", "--user", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.freedesktop.Platform 23.08 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--user",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok(
                    "org.freedesktop.Platform\t23.08\t400 MB\n",
                )),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.kde.Platform 6.7 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok("org.kde.Platform\t6.7\t750 MB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::DebianUbuntu);
    caps.has_flatpak = true;
    caps.has_systemd_coredump = true;

    let scan_ctx = ScanContext::for_home(runner.clone(), home);
    let engine = Engine::for_capabilities(&caps);
    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert!(!scans.iter().any(|r| r.module_id == "generations"));
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "flatpak" && r.available)
    );
    assert!(
        scans
            .iter()
            .any(|r| r.module_id == "coredumps" && r.available)
    );

    let clean_ctx = CleanContext::new(scan_ctx);
    let dry = engine.clean_all(&clean_ctx, None, true).expect("dry_run");
    assert!(dry.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());

    let live = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all");
    assert!(live.iter().all(|r| r.errors.is_empty()));

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
}

#[test]
fn fedora_workstation_and_silverblue_end_to_end_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    // 1. Fedora 41 Workstation (DNF5 + Flatpak + Coredumps)
    let ws_home = root.join("workstation");
    write_sized_file(&ws_home.join("var_cache_libdnf5/updates/pkg.rpm"), 16_384);
    write_sized_file(
        &ws_home.join("var_lib_systemd_coredump/core.gnome.1000.zst"),
        4096,
    );

    let ws_runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["dnf5", "flatpak"])
            .on_command(
                "dnf5",
                &[
                    "--cacheonly",
                    "repoquery",
                    "--unneeded",
                    "--queryformat",
                    "%{name}\\t%{installsize}\\n",
                ],
                Ok(CommandOutput::ok("orphan-dep\t102400\n")),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.fedoraproject.Platform 41 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok(
                    "org.fedoraproject.Platform\t41\t600 MB\n",
                )),
            ),
    );

    let mut ws_caps = HostCapabilities::linux(LinuxDistro::Fedora);
    ws_caps.has_dnf = true;
    ws_caps.has_flatpak = true;
    ws_caps.has_systemd_coredump = true;
    let ws_engine = Engine::for_capabilities(&ws_caps);

    let ws_ctx = ScanContext::for_home(ws_runner.clone(), ws_home);
    let ws_live = ws_engine
        .clean_all(&CleanContext::new(ws_ctx), None, false)
        .expect("fedora ws clean");
    assert!(ws_live.iter().all(|r| r.errors.is_empty()));
    let ws_batches = ws_runner.recorded_privileged_batches();
    assert_eq!(ws_batches.len(), 1);
    assert!(
        ws_batches[0]
            .iter()
            .any(|c| c.program == "dnf5" && c.args == ["clean", "all"])
    );
    assert!(
        !ws_batches[0]
            .iter()
            .any(|c| c.args.contains(&"autoremove".to_string()))
    );
    assert!(
        ws_batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(ws_batches[0].iter().any(|c| c.program == "find"));

    // 2. Fedora Silverblue (rpm-ostree + Flatpak)
    let sb_home = root.join("silverblue");
    write_sized_file(&sb_home.join("var_cache_rpm_ostree/repo/summary"), 8192);
    let sb_runner = Arc::new(MockCommandRunner::new().with_available("rpm-ostree").on_command(
        "rpm-ostree",
        &["status", "--json"],
        Ok(CommandOutput::ok(
            r#"{"deployments":[{"booted":true,"pinned":false,"staged":false,"version":"41.1"}]}"#,
        )),
    ));
    let mut sb_caps = HostCapabilities::linux(LinuxDistro::Fedora);
    sb_caps.is_ostree = true;
    sb_caps.has_rpm_ostree = true;
    let sb_engine = Engine::for_capabilities(&sb_caps);
    let mut sb_ctx = ScanContext::for_home(sb_runner.clone(), sb_home);
    sb_ctx.capabilities = sb_caps;
    let sb_live = sb_engine
        .clean_all(&CleanContext::new(sb_ctx), None, false)
        .expect("silverblue clean");
    assert!(sb_live.iter().all(|r| r.errors.is_empty()));
    let sb_batches = sb_runner.recorded_privileged_batches();
    assert_eq!(sb_batches.len(), 1);
    assert!(
        sb_batches[0]
            .iter()
            .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--base", "--repomd"])
    );
}

#[test]
fn arch_linux_end_to_end_paccache_aur_coredumps_and_opt_in_orphans() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("arch-home");
    write_sized_file(&home.join(".cache/yay/pkg-git/src.tar.gz"), 4096);
    write_sized_file(&home.join(".cache/yay/vcs.json"), 64);
    write_sized_file(&home.join(".cache/paru/clone/pkg.tar.zst"), 2048);
    write_sized_file(&home.join(".cache/paru/devel.toml"), 32);
    write_sized_file(
        &home.join("var_lib_systemd_coredump/core.zsh.1000.zst"),
        1024,
    );

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("pacman")
            .on_command(
                "paccache",
                &["-d", "-k", "3"],
                Ok(CommandOutput::ok(
                    "==> finished dry run: 8 candidates (disk space saved: 250.0 MiB)\n",
                )),
            )
            .on_command(
                "paccache",
                &["-d", "-u", "-k", "0"],
                Ok(CommandOutput::ok(
                    "==> finished dry run: 2 candidates (disk space saved: 30.0 MiB)\n",
                )),
            )
            .on_command(
                "pacman",
                &["-Qtdq"],
                Ok(CommandOutput::ok("orphan-helper\n")),
            )
            .on_command(
                "pacman",
                &["-Qi", "orphan-helper"],
                Ok(CommandOutput::ok("Installed Size : 12.00 MiB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::Arch);
    caps.has_pacman = true;
    caps.has_paccache = true;
    caps.has_systemd_coredump = true;
    let engine = Engine::for_capabilities(&caps);

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home.clone());
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(3),
        older_than_days: None,
    };

    let live = engine
        .clean_all(&CleanContext::new(scan_ctx.clone()), None, false)
        .expect("arch clean");
    assert!(live.iter().all(|r| r.errors.is_empty()));
    assert!(home.join(".cache/yay/vcs.json").exists());
    assert!(!home.join(".cache/yay/pkg-git").exists());
    assert!(home.join(".cache/paru/devel.toml").exists());
    assert!(!home.join(".cache/paru/clone").exists());

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "paccache" && c.args == ["-r", "-k", "3"])
    );
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "paccache" && c.args == ["-r", "-u", "-k", "0"])
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
    assert!(
        !batches[0]
            .iter()
            .any(|c| c.program == "pacman" && c.args.contains(&"-Rns".to_string()))
    );

    // Opt-in orphans
    let opt_ctx =
        CleanContext::new(scan_ctx).with_opt_in(bit_janitor::core::types::OptInKind::PacmanOrphans);
    engine
        .clean_all(&opt_ctx, Some(&["arch_pacman".to_string()]), false)
        .expect("arch orphans opt-in");
    let batches2 = runner.recorded_privileged_batches();
    assert_eq!(batches2.len(), 2);
    assert!(
        batches2[1]
            .iter()
            .any(|c| c.program == "pacman" && c.args == ["-Rns", "--noconfirm", "orphan-helper"])
    );
}

#[test]
fn opensuse_tumbleweed_end_to_end_zypper_snapper_and_linux_cleanup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("opensuse-home");
    write_sized_file(&home.join("var_cache_zypp/packages/pkg.rpm"), 16_384);
    write_sized_file(
        &home.join("var_lib_systemd_coredump/core.app.1000.zst"),
        4096,
    );

    let configs_csv = "config,subvolume\nroot,/\n";
    let root_csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-10-01 12:00:00,root,1048576,number,zypp pre,
root,/,11,no,no,post,10,2026-10-01 12:05:00,root,2097152,number,zypp post,
root,/,42,no,no,single,,2026-12-01 12:00:00,root,4194304,number,btrfs default,
root,/,50*,yes,yes,single,,2026-12-08 12:00:00,root,8388608,number,active booted,
";
    let zypper_dry = "\
Reading installed packages...
The following 2 packages are going to be REMOVED:
  kernel-default-6.11.0-1.1  kernel-default-6.11.1-1.1

2 packages to remove.
After the operation, 250.0 MiB will be freed.
";

    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available_all(["zypper", "snapper", "btrfs", "flatpak"])
            .on_command(
                "zypper",
                &[
                    "--non-interactive",
                    "--no-refresh",
                    "purge-kernels",
                    "--dry-run",
                ],
                Ok(CommandOutput::ok(zypper_dry)),
            )
            .on_command(
                "snapper",
                &["--csvout", "list-configs"],
                Ok(CommandOutput::ok(configs_csv)),
            )
            .on_command(
                "btrfs",
                &["subvolume", "get-default", "/"],
                Ok(CommandOutput::ok(
                    "ID 300 gen 123 top level 256 path @/.snapshots/42/snapshot\n",
                )),
            )
            .on_command(
                "snapper",
                &["--utc", "--csvout", "-c", "root", "list"],
                Ok(CommandOutput::ok(root_csv)),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.gnome.Platform 47 r\nProceed? [Y/n]: n\n".to_string(),
                    stderr: String::new(),
                },
            )
            .on_command(
                "flatpak",
                &[
                    "list",
                    "--system",
                    "--runtime",
                    "--columns=application,branch,size",
                ],
                Ok(CommandOutput::ok("org.gnome.Platform\t47\t500 MB\n")),
            ),
    );

    let mut caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
    caps.has_zypper = true;
    caps.has_snapper = true;
    caps.has_flatpak = true;
    caps.has_systemd_coredump = true;
    let engine = Engine::for_capabilities(&caps);

    let mut scan_ctx = ScanContext::for_home(runner.clone(), home);
    scan_ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };

    let scans = engine.scan_all(&scan_ctx, None).expect("scan_all");
    assert!(!scans.iter().any(|r| r.module_id == "generations"));
    assert!(!scans.iter().any(|r| r.module_id == "fedora_dnf"));
    assert!(!scans.iter().any(|r| r.module_id == "arch_pacman"));

    let zypper_rep = scans
        .iter()
        .find(|r| r.module_id == "opensuse_zypper")
        .unwrap();
    assert!(zypper_rep.available);
    assert!(
        zypper_rep
            .items
            .iter()
            .any(|i| i.id == "opensuse_zypper:cache")
    );
    assert!(
        zypper_rep
            .items
            .iter()
            .any(|i| i.id == "opensuse_zypper:purge_kernels")
    );

    let snapper_rep = scans.iter().find(|r| r.module_id == "snapper").unwrap();
    assert!(snapper_rep.available);
    assert_eq!(snapper_rep.items.len(), 1);
    assert_eq!(snapper_rep.items[0].id, "snapper:root:pair:10:11");
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":0")));
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":42")));
    assert!(!snapper_rep.items.iter().any(|i| i.id.contains(":50")));

    // Dry-run executes no privileged batches
    let clean_ctx = CleanContext::new(scan_ctx);
    let dry = engine.clean_all(&clean_ctx, None, true).expect("dry_run");
    assert!(dry.iter().all(|r| r.errors.is_empty()));
    assert!(runner.recorded_privileged_batches().is_empty());

    // Live clean runs all privileged operations in a single batch
    let live = engine
        .clean_all(&clean_ctx, None, false)
        .expect("clean_all");
    assert!(live.iter().all(|r| r.errors.is_empty()));

    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "zypper" && c.args == ["--non-interactive", "clean", "--all"])
    );
    assert!(batches[0].iter().any(|c| {
        c.program == "zypper" && c.args == ["--non-interactive", "--no-refresh", "purge-kernels"]
    }));
    assert!(batches[0].iter().any(
        |c| c.program == "snapper" && c.args == ["-c", "root", "delete", "--sync", "10", "11"]
    ));
    assert!(
        batches[0]
            .iter()
            .filter(|c| c.program == "snapper")
            .all(|c| !c.args.iter().any(|a| a == "0"
                || a == "42"
                || a == "50"
                || a.contains("..")
                || a == "10-11"))
    );
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "flatpak" && c.args.contains(&"--system".to_string()))
    );
    assert!(batches[0].iter().any(|c| c.program == "find"));
}
