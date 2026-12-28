use bit_janitor::core::format::{checked_cutoff_days, format_bytes, parse_human_size};
use bit_janitor::core::modules::{
    ApfsSnapshotsModule, ArchPacmanModule, ContainersModule, CoredumpsModule, FedoraDnfModule,
    FlatpakModule, GenerationsModule, HomebrewModule, NixStoreModule, OpenSuseZypperModule,
    SnapperModule, SystemTempModule, XcodeModule,
};
use bit_janitor::core::types::RetentionPolicy;
use chrono::{TimeZone, Utc};
use std::path::PathBuf;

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
