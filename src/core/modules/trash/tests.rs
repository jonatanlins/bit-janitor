use super::*;
use crate::core::command::MockCommandRunner;
use crate::core::types::ActionStatus;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;

fn test_scan_ctx(home: &Path) -> ScanContext {
    ScanContext::for_home(Arc::new(MockCommandRunner::new()), home.to_path_buf())
}

#[test]
fn scan_returns_empty_when_trash_missing_or_empty() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    let ctx = test_scan_ctx(home);
    let module = TrashModule::new();

    // Missing Trash directory
    let missing_report = module.scan(&ctx).expect("scan missing");
    assert!(missing_report.available);
    assert!(missing_report.items.is_empty());
    assert!(missing_report.warnings.is_empty());

    // Empty Freedesktop Trash subdirectories
    let trash = home.join(".local/share/Trash");
    fs::create_dir_all(trash.join("files")).unwrap();
    fs::create_dir_all(trash.join("info")).unwrap();
    fs::create_dir_all(trash.join("expunged")).unwrap();

    let empty_report = module.scan(&ctx).expect("scan empty");
    assert!(empty_report.available);
    assert!(empty_report.items.is_empty());
    assert!(empty_report.warnings.is_empty());
}

#[test]
fn scans_dry_runs_and_empties_user_trash_preserving_subdirs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    let trash = home.join(".local/share/Trash");
    let files_dir = trash.join("files");
    let info_dir = trash.join("info");
    let expunged_dir = trash.join("expunged");

    fs::create_dir_all(files_dir.join("nested-dir")).unwrap();
    fs::create_dir_all(&info_dir).unwrap();
    fs::create_dir_all(&expunged_dir).unwrap();

    let trashed_file = files_dir.join("photo.png");
    let nested_file = files_dir.join("nested-dir/doc.txt");
    let info_file = info_dir.join("photo.png.trashinfo");
    let expunged_file = expunged_dir.join("staged.bin");
    let dirsizes_file = trash.join("directorysizes");

    fs::write(&trashed_file, vec![0u8; 2048]).unwrap();
    fs::write(&nested_file, vec![0u8; 1024]).unwrap();
    fs::write(&info_file, vec![0u8; 120]).unwrap();
    fs::write(&expunged_file, vec![0u8; 512]).unwrap();
    fs::write(&dirsizes_file, vec![0u8; 64]).unwrap();

    let expected_total = 2048 + 1024 + 120 + 512 + 64;
    let ctx = test_scan_ctx(home);
    let module = TrashModule::new();

    let scan_report = module.scan(&ctx).expect("scan");
    assert_eq!(scan_report.items.len(), 1);
    let item = &scan_report.items[0];
    assert_eq!(item.id, "trash:user");
    assert_eq!(item.risk_level, RiskLevel::Moderate);
    assert!(item.selected_by_default);
    assert!(!item.requires_root);
    assert!(!item.size_estimated);
    assert_eq!(item.size_bytes, expected_total);
    assert!(item.description.contains("2 items in "));

    let clean_ctx = CleanContext::new(ctx.clone());

    // Dry-run does not modify filesystem
    let dry_report = module.clean(&clean_ctx, true).expect("dry-run");
    assert_eq!(dry_report.bytes_reclaimed, expected_total);
    assert_eq!(dry_report.actions.len(), 1);
    assert_eq!(dry_report.actions[0].status, ActionStatus::DryRun);
    assert!(trashed_file.exists());
    assert!(nested_file.exists());
    assert!(info_file.exists());
    assert!(expunged_file.exists());
    assert!(dirsizes_file.exists());

    // Live clean empties contents while keeping files/, info/, expunged/ dirs intact
    let live_report = module.clean(&clean_ctx, false).expect("live clean");
    assert!(live_report.errors.is_empty());
    assert_eq!(live_report.bytes_reclaimed, expected_total);
    assert_eq!(live_report.actions.len(), 1);
    assert_eq!(live_report.actions[0].status, ActionStatus::Cleaned);

    assert!(files_dir.is_dir());
    assert!(info_dir.is_dir());
    assert!(expunged_dir.is_dir());
    assert!(!trashed_file.exists());
    assert!(!nested_file.exists());
    assert!(!info_file.exists());
    assert!(!expunged_file.exists());
    assert!(!dirsizes_file.exists());

    // Re-scan after clean is empty
    let after_scan = module.scan(&ctx).expect("rescan");
    assert!(after_scan.items.is_empty());
}

#[test]
fn detects_and_cleans_zero_byte_trashed_files_and_orphan_metadata() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    let trash = home.join(".local/share/Trash");
    let files_dir = trash.join("files");
    let info_dir = trash.join("info");

    fs::create_dir_all(&files_dir).unwrap();
    fs::create_dir_all(&info_dir).unwrap();

    // Zero-byte trashed file only (0 bytes total, 1 entry in files/)
    let zero_file = files_dir.join("empty.txt");
    fs::write(&zero_file, b"").unwrap();

    let ctx = test_scan_ctx(home);
    let module = TrashModule::new();
    let scan_zero = module.scan(&ctx).expect("scan zero-byte");
    assert_eq!(scan_zero.items.len(), 1);
    assert_eq!(scan_zero.items[0].size_bytes, 0);
    assert!(scan_zero.items[0].description.contains("1 item in "));

    let clean_ctx = CleanContext::new(ctx.clone());
    let clean_zero = module.clean(&clean_ctx, false).expect("clean zero-byte");
    assert!(clean_zero.errors.is_empty());
    assert!(!zero_file.exists());

    // Orphaned .trashinfo metadata with empty files/
    let orphan_info = info_dir.join("orphan.trashinfo");
    fs::write(&orphan_info, b"[Trash Info]\nPath=/tmp/orphan\n").unwrap();

    let scan_orphan = module.scan(&ctx).expect("scan orphan info");
    assert_eq!(scan_orphan.items.len(), 1);
    assert!(
        scan_orphan.items[0]
            .description
            .contains("Residual Trash metadata")
    );

    let clean_orphan = module.clean(&clean_ctx, false).expect("clean orphan info");
    assert!(clean_orphan.errors.is_empty());
    assert!(!orphan_info.exists());
}

#[test]
fn handles_trashed_symlinks_without_following_targets() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let outside_target = root.join("important-user-file.txt");
    fs::write(&outside_target, vec![b'A'; 4096]).unwrap();

    let files_dir = home.join(".local/share/Trash/files");
    fs::create_dir_all(&files_dir).unwrap();
    let link_to_outside = files_dir.join("link-outside");
    let link_to_nix = files_dir.join("result");
    symlink(&outside_target, &link_to_outside).unwrap();
    symlink("/nix/store/fake-store-item", &link_to_nix).unwrap();

    let ctx = test_scan_ctx(&home);
    let module = TrashModule::new();
    let scan = module.scan(&ctx).expect("scan symlinks");
    assert_eq!(scan.items.len(), 1);
    // Should measure symlink sizes, never the 4096-byte external target
    assert!(scan.items[0].size_bytes < 4096);

    let clean_ctx = CleanContext::new(ctx);
    let report = module.clean(&clean_ctx, false).expect("clean symlinks");
    assert!(report.errors.is_empty());
    assert!(fs::symlink_metadata(&link_to_outside).is_err());
    assert!(fs::symlink_metadata(&link_to_nix).is_err());
    assert_eq!(fs::read(&outside_target).unwrap().len(), 4096);
}

#[test]
fn refuses_symlinked_trash_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let target_dir = root.join("do-not-delete");
    fs::create_dir_all(target_dir.join("files")).unwrap();
    fs::write(target_dir.join("files/keep.txt"), b"important").unwrap();

    // Case 1: Trash itself is a symlink
    let data_dir = home.join(".local/share");
    fs::create_dir_all(&data_dir).unwrap();
    let trash_link = data_dir.join("Trash");
    symlink(&target_dir, &trash_link).unwrap();

    let ctx = test_scan_ctx(&home);
    let module = TrashModule::new();
    let report = module.scan(&ctx).expect("scan symlinked Trash");
    assert!(report.items.is_empty());
    assert!(!report.warnings.is_empty());

    let clean_ctx = CleanContext::new(ctx.clone());
    let clean_res = module.clean(&clean_ctx, false).expect("clean symlinked");
    assert!(clean_res.actions.is_empty());
    assert!(target_dir.join("files/keep.txt").exists());

    // Case 2: Trash/files is a symlink
    fs::remove_file(&trash_link).unwrap();
    fs::create_dir_all(&trash_link).unwrap();
    symlink(target_dir.join("files"), trash_link.join("files")).unwrap();

    let sub_report = module.scan(&ctx).expect("scan symlinked files");
    assert!(sub_report.items.is_empty());
    assert!(!sub_report.warnings.is_empty());
    assert!(target_dir.join("files/keep.txt").exists());
}

#[test]
fn macos_scans_and_empties_flat_trash_preserving_dir_and_localized_marker() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let trash = home.join(".Trash");
    let nested_dir = trash.join("old-folder");
    let outside_target = root.join("important.txt");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(&outside_target, vec![b'Z'; 4096]).unwrap();

    let trashed_file = trash.join("installer.dmg");
    let nested_file = nested_dir.join("notes.txt");
    let localized = trash.join(".localized");
    let ds_store = trash.join(".DS_Store");
    let trashed_link = trash.join("alias-to-outside");
    fs::write(&trashed_file, vec![0u8; 2048]).unwrap();
    fs::write(&nested_file, vec![0u8; 512]).unwrap();
    fs::write(&localized, b"").unwrap();
    fs::write(&ds_store, vec![0u8; 256]).unwrap();
    symlink(&outside_target, &trashed_link).unwrap();

    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
    let module = TrashModule::new();

    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.items.len(), 1);
    assert!(scan.items[0].description.contains("3 items in "));
    // Excludes .DS_Store/.localized and does not follow symlink target (4096 bytes)
    assert!(scan.items[0].size_bytes >= 2048 + 512);
    assert!(scan.items[0].size_bytes < 4096);

    let clean_ctx = CleanContext::new(ctx.clone());
    let dry = module.clean(&clean_ctx, true).expect("dry-run");
    assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
    assert!(trashed_file.exists());

    let live = module.clean(&clean_ctx, false).expect("clean");
    assert!(live.errors.is_empty());
    assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
    assert!(trash.is_dir());
    assert!(localized.exists());
    assert!(!trashed_file.exists());
    assert!(!nested_file.exists());
    assert!(fs::symlink_metadata(&trashed_link).is_err());
    assert_eq!(fs::read(&outside_target).unwrap().len(), 4096);

    let rescan = module.scan(&ctx).expect("rescan");
    assert!(rescan.items.is_empty());
}

#[test]
fn macos_refuses_symlinked_trash_and_reports_tcc_permission_denied() {
    use crate::core::sys::is_running_as_root;
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let real_target = root.join("keep-dir");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&real_target).unwrap();
    fs::write(real_target.join("keep.txt"), b"safe").unwrap();

    let trash_path = home.join(".Trash");
    symlink(&real_target, &trash_path).unwrap();

    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home.clone());
    let module = TrashModule::new();
    let sym_scan = module.scan(&ctx).expect("scan symlinked ~/.Trash");
    assert!(sym_scan.available);
    assert!(sym_scan.items.is_empty());
    assert!(!sym_scan.warnings.is_empty());

    if !is_running_as_root() {
        fs::remove_file(&trash_path).unwrap();
        fs::create_dir_all(&trash_path).unwrap();
        fs::write(trash_path.join("item.txt"), b"x").unwrap();
        fs::set_permissions(&trash_path, fs::Permissions::from_mode(0o000)).unwrap();

        let denied_scan = module.scan(&ctx).expect("scan EPERM ~/.Trash");
        let _ = fs::set_permissions(&trash_path, fs::Permissions::from_mode(0o755));

        assert!(!denied_scan.available);
        assert!(
            denied_scan
                .unavailable_reason
                .as_deref()
                .unwrap()
                .contains("Full Disk Access")
        );
    }
}

#[test]
fn scan_report_uses_context_platform_description() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ctx =
        ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), dir.path().to_path_buf());
    let report = TrashModule::new().scan(&ctx).expect("scan");
    assert!(report.module_description.contains("~/.Trash"));
    assert!(!report.module_description.contains("XDG_DATA_HOME"));
}

#[test]
fn keeps_restore_metadata_for_items_that_could_not_be_deleted() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path();
    let trash = home.join(".local/share/Trash");
    let files = trash.join("files");
    let info = trash.join("info");
    fs::create_dir_all(&files).unwrap();
    fs::create_dir_all(&info).unwrap();
    fs::write(files.join("stuck.txt"), vec![0u8; 64]).unwrap();
    fs::write(info.join("stuck.txt.trashinfo"), b"[Trash Info]").unwrap();
    fs::write(info.join("gone.txt.trashinfo"), b"[Trash Info]").unwrap();
    fs::set_permissions(&files, fs::Permissions::from_mode(0o555)).unwrap();

    let report = TrashModule::new()
        .clean(&CleanContext::new(test_scan_ctx(home)), false)
        .expect("clean");
    fs::set_permissions(&files, fs::Permissions::from_mode(0o755)).unwrap();

    assert!(!info.join("gone.txt.trashinfo").exists());
    // UID 0 bypasses directory permissions, so the item is deleted there.
    let stuck = !crate::core::sys::is_running_as_root();
    assert_eq!(files.join("stuck.txt").exists(), stuck);
    assert_eq!(info.join("stuck.txt.trashinfo").exists(), stuck);
    assert_eq!(
        matches!(report.actions[0].status, ActionStatus::Failed(_)),
        stuck
    );
    assert!(report.bytes_reclaimed >= 12);
}
