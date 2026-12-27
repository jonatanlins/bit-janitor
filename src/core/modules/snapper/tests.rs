use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use chrono::Duration;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_csv_with_quotes_commas_important_and_markers() {
    let csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-10-01 12:00:00,root,1048576,number,\"zypp(zypper), update\",
root,/,11,no,no,post,10,2026-10-01 12:05:00,root,2097152,number,after update,
root,/,12*,no,no,single,,2026-12-08 09:00:00,root,4194304,number,booted snapshot,\"important=yes, foo=bar\"
root,/,13-,no,no,single,,2026-12-08 10:00:00,root,1024,number,active only,
root,/,14+,no,no,single,,2026-12-08 11:00:00,root,1024,number,default only,
root,/,15,-,no,single,,2026-12-08 12:00:00,root,1024,number,dash placeholder,
";
    let snaps = SnapperModule::parse_snapper_csv(csv).expect("parse csv");
    assert_eq!(snaps.len(), 7);
    assert_eq!(snaps[0].number, 0);
    assert!(snaps[0].is_protected());

    assert_eq!(snaps[1].snap_type, SnapshotType::Pre);
    assert_eq!(snaps[1].description, "zypp(zypper), update");
    assert_eq!(snaps[1].used_bytes, 1_048_576);

    assert_eq!(snaps[2].snap_type, SnapshotType::Post);
    assert_eq!(snaps[2].pre_number, Some(10));

    assert_eq!(snaps[3].number, 12);
    assert!(snaps[3].is_default);
    assert!(snaps[3].is_active);
    assert!(snaps[3].is_important);
    assert!(snaps[3].is_protected());

    assert_eq!(snaps[4].number, 13);
    assert!(snaps[4].is_active);
    assert!(!snaps[4].is_default);
    assert!(snaps[4].is_protected());

    assert_eq!(snaps[5].number, 14);
    assert!(snaps[5].is_default);
    assert!(!snaps[5].is_active);
    assert!(snaps[5].is_protected());

    assert_eq!(snaps[6].number, 15);
    assert!(!snaps[6].is_default);
    assert!(!snaps[6].is_active);
    assert!(!snaps[6].is_protected());
}

#[test]
fn protects_active_default_important_zero_pairs_and_respects_keep_days_intersection() {
    let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mk_date = |days_ago: i64| Some(now - Duration::days(days_ago));

    let snaps = vec![
        SnapperSnapshot {
            number: 0,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Single,
            pre_number: None,
            date: None,
            used_bytes: 0,
            description: "current".into(),
            is_important: false,
        },
        // Old pair #1/#2 (50 days old) -> removable when keep <= 2
        SnapperSnapshot {
            number: 1,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Pre,
            pre_number: None,
            date: mk_date(50),
            used_bytes: 1000,
            description: "zypper".into(),
            is_important: false,
        },
        SnapperSnapshot {
            number: 2,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Post,
            pre_number: Some(1),
            date: mk_date(50),
            used_bytes: 2000,
            description: "".into(),
            is_important: false,
        },
        // Pair #3/#4 where #4 is active -> BOTH #3 and #4 must be protected!
        SnapperSnapshot {
            number: 3,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Pre,
            pre_number: None,
            date: mk_date(40),
            used_bytes: 500,
            description: "active pair pre".into(),
            is_important: false,
        },
        SnapperSnapshot {
            number: 4,
            is_default: false,
            is_active: true,
            snap_type: SnapshotType::Post,
            pre_number: Some(3),
            date: mk_date(40),
            used_bytes: 500,
            description: "active pair post".into(),
            is_important: false,
        },
        // Snapshot #5 with invalid/missing date -> must NOT be deleted when --days is active
        SnapperSnapshot {
            number: 5,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Single,
            pre_number: None,
            date: None,
            used_bytes: 777,
            description: "no date".into(),
            is_important: false,
        },
        // Recent single #6 (2 days old) -> protected by both keep=1 and days=14
        SnapperSnapshot {
            number: 6,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Single,
            pre_number: None,
            date: mk_date(2),
            used_bytes: 888,
            description: "recent".into(),
            is_important: false,
        },
    ];

    // keep=0 clamps to 1, days=14 protects #6 and #5 (no date) and #3+#4 (active), deletes pair #1+#2
    let (removable, clamped) = SnapperModule::select_removable_snapshot_units(
        &snaps,
        &RetentionPolicy {
            keep_generations: Some(0),
            older_than_days: Some(14),
        },
        now,
    );
    assert!(clamped);
    assert_eq!(removable.len(), 1);
    assert_eq!(removable[0].numbers(), vec![1, 2]);
    assert_eq!(removable[0].used_bytes(), 3000);
}

#[test]
fn btrfs_get_default_cross_check_and_explicit_delete_ids_without_ranges() {
    assert_eq!(
        SnapperModule::parse_btrfs_default_snapshot_id(
            "ID 267 gen 12345 top level 256 path @/.snapshots/42/snapshot\n"
        ),
        Some(42)
    );

    let configs_csv = "config,subvolume\nroot,/\nhome,/home\n";
    let root_csv = "\
config,subvolume,number,default,active,type,pre-number,date,user,used-space,cleanup,description,userdata
root,/,0,no,no,single,,,root,0,,current,
root,/,10,no,no,pre,,2026-01-01 00:00:00,root,1000,number,dup pre,
root,/,11,no,no,post,10,2026-01-01 00:05:00,root,2000,number,dup post,
root,/,42,no,no,single,,2026-01-02 00:00:00,root,3000,number,btrfs default disguised,
root,/,50,yes,yes,single,,2026-12-08 00:00:00,root,4000,number,active,
";
    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command(
                "snapper",
                &["--csvout", "list-configs"],
                Ok(CommandOutput::ok(configs_csv)),
            )
            .on_command(
                "snapper",
                &["--utc", "--csvout", "-c", "root", "list"],
                Ok(CommandOutput::ok(root_csv)),
            )
            .on_command(
                "snapper",
                &["--utc", "--csvout", "-c", "home", "list"],
                Ok(CommandOutput::ok("config,subvolume,number\n")),
            )
            .on_command(
                "btrfs",
                &["subvolume", "get-default", "/"],
                Ok(CommandOutput::ok(
                    "ID 300 gen 99 top level 256 path @/.snapshots/42/snapshot\n",
                )),
            ),
    );

    let mut ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
    ctx.policy.retention = RetentionPolicy {
        keep_generations: Some(1),
        older_than_days: None,
    };
    let module = SnapperModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "snapper:root:pair:10:11");
    assert!(!scan.items.iter().any(|i| i.id.contains("42")));

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0][0].program, "snapper");
    assert_eq!(
        batches[0][0].args,
        vec!["-c", "root", "delete", "--sync", "10", "11"]
    );
}

#[test]
fn reports_unavailable_on_permission_denied_with_allow_users_hint() {
    let runner = Arc::new(MockCommandRunner::new().on_command_status(
        "snapper",
        &["--csvout", "list-configs"],
        CommandOutput {
            status_code: 1,
            stdout: String::new(),
            stderr: "Failure (no permissions).".to_string(),
        },
    ));
    let ctx = ScanContext::for_home(runner, PathBuf::from("/tmp"));
    let scan = SnapperModule::new().scan(&ctx).expect("scan");
    assert!(!scan.available);
    assert!(
        scan.unavailable_reason
            .as_deref()
            .unwrap()
            .contains("ALLOW_USERS")
    );
}

#[test]
fn hardens_config_csv_btrfs_default_path_and_huge_age_cutoff() {
    // Non-CSV / missing `config` header must return empty rather than misparsing error text.
    assert!(
        SnapperModule::parse_snapper_configs_csv("Warning: something went wrong\nroot,/\n")
            .is_empty()
    );

    // Both `@/.snapshots/42/snapshot` and flat `.snapshots/42/snapshot` are detected.
    assert_eq!(
        SnapperModule::parse_btrfs_default_snapshot_id(
            "ID 267 gen 12345 top level 256 path .snapshots/42/snapshot\n"
        ),
        Some(42)
    );
    assert_eq!(
        SnapperModule::parse_btrfs_default_snapshot_id(".snapshots/7/snapshot"),
        Some(7)
    );

    // Extreme `older_than_days` must not panic and must select nothing.
    let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let snaps = vec![
        SnapperSnapshot {
            number: 1,
            is_default: false,
            is_active: false,
            snap_type: SnapshotType::Single,
            pre_number: None,
            date: Some(now - Duration::days(30)),
            used_bytes: 1000,
            description: "old".into(),
            is_important: false,
        },
        SnapperSnapshot {
            number: 2,
            is_default: false,
            is_active: true,
            snap_type: SnapshotType::Single,
            pre_number: None,
            date: Some(now),
            used_bytes: 1000,
            description: "active".into(),
            is_important: false,
        },
    ];
    let (removable, _) = SnapperModule::select_removable_snapshot_units(
        &snaps,
        &RetentionPolicy {
            keep_generations: Some(1),
            older_than_days: Some(u64::MAX),
        },
        now,
    );
    assert!(removable.is_empty());
}
