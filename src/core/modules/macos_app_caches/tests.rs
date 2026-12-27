use super::allowlist::ALLOWLISTED_TARGETS;
use super::*;
use crate::core::command::MockCommandRunner;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;

#[test]
fn allowlist_invariants_forbid_wildcards_blanket_library_safari_and_overlaps() {
    let forbidden_overlaps = [
        "Library/Caches/Homebrew",
        "Library/Developer/Xcode",
        "Library/Caches/pip",
        "Library/Caches/uv",
        "Library/Caches/go-build",
        "Library/Caches/Yarn",
        "Library/Caches/pnpm",
        "Library/pnpm/store",
    ];

    for target in ALLOWLISTED_TARGETS {
        assert!(!target.rel_paths.is_empty());
        for rel in target.rel_paths {
            assert!(!rel.contains('*'), "wildcard in allowlist: {rel}");
            assert!(!rel.contains('?'), "glob in allowlist: {rel}");
            assert!(!rel.contains(".."), "traversal in allowlist: {rel}");
            assert!(
                !rel.contains("com.apple.Safari"),
                "TCC Safari container must not be in allowlist: {rel}"
            );
            let components: Vec<_> = Path::new(rel).components().collect();
            assert!(
                components.len() >= 3,
                "allowlist path too shallow (must never target ~/Library/Caches or ~/Library/Logs directly): {rel}"
            );
            assert!(
                rel.starts_with("Library/Caches/")
                    || rel.starts_with("Library/Logs/")
                    || rel.starts_with("Library/Application Support/"),
                "unexpected allowlist prefix: {rel}"
            );
            for overlap in forbidden_overlaps {
                assert!(
                    !rel.starts_with(overlap),
                    "allowlist overlaps dedicated module path `{overlap}`: {rel}"
                );
            }
        }
    }
}

#[test]
fn cleans_only_allowlisted_caches_leaving_unlisted_apps_safari_and_symlinks_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");

    let chrome_cache = home.join("Library/Caches/Google/Chrome/Default/Cache/data_0");
    let vscode_cache = home.join("Library/Application Support/Code/Cache/index.dat");
    let vscode_ext = home.join("Library/Application Support/Code/extensions/ext.vsix");
    let brew_log = home.join("Library/Logs/Homebrew/install.log");
    let safari_db = home.join("Library/Caches/com.apple.Safari/Cache.db");
    let unlisted_cache = home.join("Library/Caches/UnlistedApp/data.bin");
    let unlisted_log = home.join("Library/Logs/Unlisted.log");
    let symlink_target = dir.path().join("outside-zed");
    let symlink_keep = symlink_target.join("precious.bin");

    for (p, sz) in [
        (&chrome_cache, 1024usize),
        (&vscode_cache, 2048),
        (&vscode_ext, 512),
        (&brew_log, 256),
        (&safari_db, 4096),
        (&unlisted_cache, 4096),
        (&unlisted_log, 128),
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, vec![0u8; sz]).unwrap();
    }
    fs::create_dir_all(&symlink_target).unwrap();
    fs::write(&symlink_keep, b"do-not-delete").unwrap();
    symlink(&symlink_target, home.join("Library/Caches/Zed")).unwrap();

    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
    let module = MacOsAppCachesModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.warnings.iter().any(|w| w.contains("symlink")));
    assert!(!scan.items.iter().any(|i| i.id == "macos_caches:zed"));

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 1024 + 2048 + 256);
    assert!(!chrome_cache.exists());
    assert!(!vscode_cache.exists());
    assert!(!brew_log.exists());
    assert!(vscode_ext.exists());
    assert!(safari_db.exists());
    assert!(unlisted_cache.exists());
    assert!(unlisted_log.exists());
    assert!(symlink_keep.exists());
}

#[test]
fn reports_unavailable_on_linux() {
    let linux_ctx =
        ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
    assert!(
        !MacOsAppCachesModule::new()
            .scan(&linux_ctx)
            .unwrap()
            .available
    );
}

#[test]
fn cleans_remaining_dirs_and_credits_bytes_when_first_dir_fails() {
    use crate::core::sys::is_running_as_root;
    use std::os::unix::fs::PermissionsExt;
    if is_running_as_root() {
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let first_dir = home.join("Library/Caches/JetBrains");
    let second_dir = home.join("Library/Logs/JetBrains");
    fs::create_dir_all(&first_dir).unwrap();
    fs::create_dir_all(&second_dir).unwrap();
    let locked_file = first_dir.join("locked.bin");
    fs::write(&locked_file, vec![0u8; 1024]).unwrap();
    let second_file = second_dir.join("idea.log");
    fs::write(&second_file, vec![0u8; 2048]).unwrap();

    // Lock the first directory so removing its entries fails with PermissionDenied,
    // while the second directory remains writable and must still be cleaned and credited.
    fs::set_permissions(&first_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
    let module = MacOsAppCachesModule::new();
    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    let _ = fs::set_permissions(&first_dir, fs::Permissions::from_mode(0o755));

    assert_eq!(clean.errors.len(), 1);
    assert_eq!(clean.bytes_reclaimed, 2048);
    assert!(locked_file.exists());
    assert!(!second_file.exists());
    assert_eq!(clean.actions.len(), 1);
    assert_eq!(clean.actions[0].bytes_reclaimed, 2048);
    assert!(matches!(
        clean.actions[0].status,
        crate::core::types::ActionStatus::Failed(_)
    ));
}
