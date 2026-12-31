use crate::common::write_file;
use bit_janitor::core::cancel::CancelToken;
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::safety::{
    DirInspectOutcome, assert_safe_direct_delete, assert_safe_user_clean_dir,
    inspect_user_clean_dir_cancellable, resolve_safe_user_clean_dirs,
    safe_remove_dir_contents_filtered,
};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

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

    let outcome = safe_remove_dir_contents_filtered(&cache, Some(&home), |name| {
        name == OsStr::new("keep.json")
    })
    .expect("filtered removal");
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.freed_bytes, 256);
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
