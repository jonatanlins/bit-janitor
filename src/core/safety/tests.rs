use super::policy::{PROTECTED_HOME_SUBDIRS, check_normalized_forbidden_with_case};
use super::*;
use crate::core::cancel::CancelToken;
use crate::core::error::CleanerError;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::path::Path;

#[test]
fn rejects_nix_store_and_system_roots() {
    assert!(matches!(
        assert_safe_direct_delete(Path::new("/nix/store/abc-pkg")),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete(Path::new("/nix/var/nix/profiles/system-1-link")),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete(Path::new("/tmp")),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete(Path::new("/")),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete(Path::new("relative/path")),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete(Path::new("/tmp/../nix/store/abc")),
        Err(CleanerError::UnsafePath { .. })
    ));
}

#[test]
fn allows_removing_result_symlink_pointing_to_nix_store() {
    let dir = tempfile::tempdir().expect("tempdir");
    let link_path = dir.path().join("result");
    symlink("/nix/store/fake-hash-pkg", &link_path).expect("create symlink");
    assert_safe_direct_delete(&link_path).expect("symlink in tempdir should be safe");
    safe_remove_file(&link_path).expect("removing symlink itself must succeed");
    assert!(!link_path.exists());
    assert!(fs::symlink_metadata(&link_path).is_err());
}

#[test]
fn rejects_root_dir_and_home_dir_for_cache_deletion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let cache = home.join(".cache/custom");
    fs::create_dir_all(&cache).unwrap();

    assert!(matches!(
        assert_safe_user_clean_dir(Path::new("/root"), &home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(&home, &home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(&home.join("./"), &home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(Path::new("/nix/store/fake"), &home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(Path::new("relative/cache"), &home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(&home.join("../home"), &home),
        Err(CleanerError::UnsafePath { .. })
    ));

    let via_symlink = dir.path().join("home-link");
    symlink(&home, &via_symlink).unwrap();
    assert!(matches!(
        assert_safe_user_clean_dir(&via_symlink, &home),
        Err(CleanerError::UnsafePath { .. })
    ));

    assert_safe_user_clean_dir(&cache, &home).expect("nested cache dir should be safe");
    assert_safe_user_clean_dir(Path::new("/custom/cache/npm"), &home)
        .expect("custom absolute cache dir should be safe");
}

#[test]
fn rejects_macos_system_roots_private_paths_and_sip_prefixes() {
    for forbidden in [
        "/System",
        "/System/Library",
        "/System/Library/CoreServices/Finder.app",
        "/System/Applications",
        "/System/Applications/Safari.app",
        "/System/Volumes",
        "/System/Volumes/Data",
        "/Library",
        "/Applications",
        "/Users",
        "/Volumes",
        "/cores",
        "/opt",
        "/private",
        "/private/tmp",
        "/private/var",
        "/private/var/tmp",
        "/private/var/folders",
        "/private/etc",
        "/var/folders",
    ] {
        assert!(
            matches!(
                assert_safe_direct_delete(Path::new(forbidden)),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected {forbidden} to be rejected"
        );
    }

    // Writable user/temp children under `/System/Volumes/Data` and `/private/tmp` remain valid
    assert_safe_direct_delete(Path::new("/System/Volumes/Data/Users/alice/.cache/uv"))
        .expect("writable child under /System/Volumes/Data must be permitted");
    assert_safe_direct_delete(Path::new("/private/tmp/stale-file"))
        .expect("child inside /private/tmp must be permitted");
}

#[test]
fn case_insensitive_apfs_check_rejects_mixed_case_protected_paths() {
    for mixed in [
        "/NIX/STORE/abc-pkg",
        "/nix/Var/Nix/Profiles/system-1-link",
        "/SYSTEM/library/CoreServices",
        "/System/APPLICATIONS/Mail.app",
        "/Private/Tmp",
        "/library",
    ] {
        let p = Path::new(mixed);
        assert!(
            matches!(
                check_normalized_forbidden_with_case(p, p, true),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected case-insensitive APFS check to reject {mixed}"
        );
    }

    // Boundary check: `/nix/store2` must not match `/nix/store` prefix
    let store2 = Path::new("/nix/store2/item");
    assert!(check_normalized_forbidden_with_case(store2, store2, true).is_ok());
}

#[test]
fn rejects_protected_user_home_subdirs_in_cache_clean() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    for sub in PROTECTED_HOME_SUBDIRS {
        fs::create_dir_all(home.join(sub)).unwrap();
    }
    let pip_cache = home.join("Library/Caches/pip");
    let pnpm_store = home.join("Library/pnpm/store");
    fs::create_dir_all(&pip_cache).unwrap();
    fs::create_dir_all(&pnpm_store).unwrap();

    for sub in PROTECTED_HOME_SUBDIRS {
        let candidate = home.join(sub);
        assert!(
            matches!(
                assert_safe_user_clean_dir(&candidate, &home),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected ~/{sub} to be protected"
        );
    }

    assert_safe_user_clean_dir(&pip_cache, &home).expect("Library/Caches/pip should be safe");
    assert_safe_user_clean_dir(&pnpm_store, &home).expect("Library/pnpm/store should be safe");
}

#[test]
fn rejects_distro_pkg_databases_and_allows_explicit_safe_leaves() {
    for forbidden in [
        "/var/cache",
        "/var/lib/systemd",
        "/var/cache/dnf",
        "/var/cache/libdnf5",
        "/var/cache/zypp",
        "/var/lib/rpm",
        "/var/lib/rpm/rpmdb.sqlite",
        "/var/lib/dnf",
        "/var/lib/dnf/history.sqlite",
        "/var/lib/pacman",
        "/var/lib/pacman/local",
        "/var/cache/pacman/pkg",
        "/var/cache/pacman/pkg/linux-6.12.tar.zst",
        "/var/lib/flatpak",
        "/var/lib/flatpak/repo",
    ] {
        assert!(
            matches!(
                assert_safe_direct_delete(Path::new(forbidden)),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected {forbidden} to be rejected"
        );
    }

    // Legitimate safe leaf directories remain permitted
    assert_safe_direct_delete(Path::new("/var/lib/systemd/coredump"))
        .expect("systemd coredump directory should be allowed");

    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    fs::create_dir_all(home.join("Library/Logs/Homebrew")).unwrap();
    fs::create_dir_all(home.join("Library/Developer/Xcode/DerivedData")).unwrap();
    assert_safe_user_clean_dir(&home.join("Library/Logs/Homebrew"), &home)
        .expect("explicit Library/Logs/Homebrew should be allowed");
    assert_safe_user_clean_dir(&home.join("Library/Developer/Xcode/DerivedData"), &home)
        .expect("explicit DerivedData should be allowed");
}

#[test]
fn resolves_inspects_and_clears_filtered_user_dirs_safely() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let home = root.join("home");
    let target = home.join(".cache/aur");
    let external = root.join("external");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::write(target.join("pkg.tar.zst"), vec![0u8; 512]).unwrap();
    fs::write(target.join("vcs.json"), b"{}").unwrap();
    fs::write(external.join("keep.txt"), b"safe").unwrap();

    let sym_link = home.join(".cache/aur-sym");
    symlink(&external, &sym_link).unwrap();
    let broken_link = home.join(".cache/broken-sym");
    symlink(root.join("missing-target"), &broken_link).unwrap();

    // inspect_user_clean_dir skips preserved entry, warns on symlink, and rejects protected dir
    match inspect_user_clean_dir(&target, &home, "AUR cache", |n| n == "vcs.json") {
        DirInspectOutcome::Safe(info) => {
            assert_eq!(info.bytes, 512);
            assert_eq!(info.entry_count, 1);
        }
        other => panic!("expected Safe outcome, got {other:?}"),
    }
    assert!(matches!(
        inspect_user_clean_dir(&sym_link, &home, "AUR cache", |_| false),
        DirInspectOutcome::Warning(w) if w.contains("symlink")
    ));
    assert!(matches!(
        inspect_user_clean_dir(&home, &home, "home", |_| false),
        DirInspectOutcome::Warning(w) if w.contains("unsafe")
    ));

    // resolve_safe_user_clean_dirs deduplicates canonical equivalents and rejects symlinks
    let mut warnings = Vec::new();
    let resolved = resolve_safe_user_clean_dirs(
        &[
            target.clone(),
            target.join("."),
            sym_link.clone(),
            broken_link.clone(),
            home.clone(),
        ],
        &home,
        "cache",
        &mut warnings,
    );
    assert_eq!(resolved, vec![target.clone()]);
    assert_eq!(warnings.len(), 3);

    // safe_remove_dir_contents_filtered rejects symlinks (even broken) and preserves kept files
    assert!(matches!(
        safe_remove_dir_contents_filtered(&broken_link, Some(&home), |_| false),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        safe_remove_user_dir_contents(&home, &home),
        Err(CleanerError::UnsafePath { .. })
    ));

    let outcome =
        safe_remove_dir_contents_filtered(&target, Some(&home), |n| n == "vcs.json").unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.freed_bytes, 512);
    assert!(target.join("vcs.json").exists());
    assert!(!target.join("pkg.tar.zst").exists());
    assert!(external.join("keep.txt").exists());
}

#[test]
fn cancellable_measurements_abort_when_cancelled() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("blob.bin");
    fs::write(&file, vec![0u8; 64]).unwrap();

    let token = CancelToken::new();
    assert_eq!(
        measure_paths_cancellable(&[dir.path().to_path_buf()], &token).expect("measure"),
        64
    );

    token.cancel();
    assert!(matches!(
        measure_paths_cancellable(&[dir.path().to_path_buf()], &token),
        Err(CleanerError::Cancelled)
    ));
    assert!(matches!(
        inspect_user_clean_dir_cancellable(dir.path(), dir.path(), "test", |_| false, &token),
        Err(CleanerError::Cancelled)
    ));
    let mut warnings = Vec::new();
    assert!(matches!(
        measure_cache_dir_cancellable(dir.path(), &mut warnings, &token),
        Err(CleanerError::Cancelled)
    ));
}

#[test]
fn rejects_home_directory_ancestor_such_as_silverblue_var_home() {
    let dir = tempfile::tempdir().expect("tempdir");
    let var_home = dir.path().join("var/home");
    let alice_home = var_home.join("alice");
    fs::create_dir_all(&alice_home).unwrap();

    assert!(matches!(
        assert_safe_user_clean_dir(&var_home, &alice_home),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_user_clean_dir(dir.path(), &alice_home),
        Err(CleanerError::UnsafePath { .. })
    ));

    let safe_cache = alice_home.join(".cache/uv");
    fs::create_dir_all(&safe_cache).unwrap();
    assert_safe_user_clean_dir(&safe_cache, &alice_home).expect("nested cache must be allowed");
}

#[test]
fn rejects_symlink_inside_symlinked_ancestor_pointing_to_forbidden_prefix() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Absolute symlink ancestor (works whether `/nix/store` exists on host or is dangling)
    let store_link = dir.path().join("link-to-store");
    symlink("/nix/store", &store_link).unwrap();
    let nested_candidate = store_link.join("fake-hash-pkg");
    assert!(matches!(
        assert_safe_direct_delete(&nested_candidate),
        Err(CleanerError::UnsafePath { .. })
    ));

    // Relative symlink ancestor traversing up to a forbidden prefix
    // (`/System/Library` is non-symlinked and forbidden on both Linux and macOS)
    let rel_link = dir.path().join("rel-to-sip");
    symlink(
        "../../../../../../../../../../../../System/Library",
        &rel_link,
    )
    .unwrap();
    assert!(matches!(
        assert_safe_direct_delete(&rel_link.join("CoreServices")),
        Err(CleanerError::UnsafePath { .. })
    ));

    // Direct GC-root symlink inside a safe directory pointing to /nix/store must still be allowed
    let gc_root = dir.path().join("result");
    symlink("/nix/store/fake-hash-pkg", &gc_root).unwrap();
    assert_safe_direct_delete(&gc_root).expect("safe GC root symlink must remain removable");

    // Symlink loop in ancestor must be rejected loudly
    let loop_a = dir.path().join("loop-a");
    let loop_b = dir.path().join("loop-b");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();
    assert!(matches!(
        assert_safe_direct_delete(&loop_a.join("child")),
        Err(CleanerError::UnsafePath { .. })
    ));
}

#[test]
fn removes_read_only_user_owned_cache_dirs_without_following_symlinks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let outside = dir.path().join("outside");
    let go_mod = home.join("go/pkg/mod/cache/download/example.com/pkg");
    fs::create_dir_all(&go_mod).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let outside_file = outside.join("keep.txt");
    fs::write(&outside_file, b"important").unwrap();
    let ro_file = go_mod.join("v1.0.0.zip");
    fs::write(&ro_file, vec![0u8; 256]).unwrap();
    symlink(&outside, go_mod.join("sym-outside")).unwrap();

    // Simulate Go's read-only 0444 file and 0555 directory permissions
    fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&go_mod, fs::Permissions::from_mode(0o555)).unwrap();

    let cache_root = home.join("go/pkg/mod/cache");
    let outcome = safe_remove_user_dir_contents(&cache_root, &home)
        .expect("should delete read-only user-owned directories cleanly");
    assert!(outcome.failures.is_empty());
    assert!(outcome.freed_bytes >= 256);
    assert!(!go_mod.exists());
    assert!(outside_file.exists());
}

#[test]
fn rejects_etc_and_usr_children_for_direct_delete() {
    for forbidden in [
        "/etc/passwd",
        "/usr/lib/foo",
        "/boot/vmlinuz",
        "/proc/self/cmdline",
        "/sys/class/net",
        "/dev/null",
        "/run/dbus/system_bus_socket",
        "/private/etc/hosts",
    ] {
        assert!(
            matches!(
                assert_safe_direct_delete(Path::new(forbidden)),
                Err(CleanerError::UnsafePath { .. })
            ),
            "expected {forbidden} to be rejected"
        );
    }
}

#[test]
fn assert_safe_direct_delete_under_enforces_strict_containment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let child_file = allowed.join("item.tmp");
    fs::write(&child_file, b"ok").unwrap();
    let child_dir = allowed.join("subdir");
    fs::create_dir_all(&child_dir).unwrap();
    let outside_file = outside.join("keep.txt");
    fs::write(&outside_file, b"keep").unwrap();
    let escape_link = allowed.join("escape");
    symlink(&outside, &escape_link).unwrap();

    // Base itself, parent, sibling, and symlink escape must all be rejected
    assert!(matches!(
        assert_safe_direct_delete_under(&allowed, &allowed),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete_under(dir.path(), &allowed),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete_under(&outside_file, &allowed),
        Err(CleanerError::UnsafePath { .. })
    ));
    assert!(matches!(
        assert_safe_direct_delete_under(&escape_link.join("keep.txt"), &allowed),
        Err(CleanerError::UnsafePath { .. })
    ));

    // Strict children succeed
    safe_remove_file_under(&child_file, &allowed).expect("child file should be removed");
    safe_remove_dir_all_under(&child_dir, &allowed).expect("child dir should be removed");
    assert!(!child_file.exists());
    assert!(!child_dir.exists());
    assert!(outside_file.exists());
}

/// `fs::remove_dir_all` cannot delete a directory whose parent is read-only and not covered by the
/// permission repair, so a read-only cache root yields a removable subtree plus undeletable entries.
#[test]
fn undeletable_entries_do_not_hide_freed_bytes_or_stop_the_clear() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let cache = home.join(".cache/tool");
    for name in ["a", "b", "c"] {
        fs::create_dir_all(cache.join(name)).unwrap();
        fs::write(cache.join(name).join("blob.bin"), vec![0u8; 100]).unwrap();
    }
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o555)).unwrap();

    let outcome = safe_remove_user_dir_contents(&cache, &home).expect("root is valid");
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(outcome.freed_bytes, 300);
    for name in ["a", "b", "c"] {
        assert!(!cache.join(name).join("blob.bin").exists());
    }
    // UID 0 bypasses directory permissions, so nothing is undeletable there.
    let expected_failures = if crate::core::sys::is_running_as_root() {
        0
    } else {
        3
    };
    assert_eq!(outcome.failures.len(), expected_failures);
}

#[test]
fn removal_outcome_accumulates_partial_results_and_bounds_its_summary() {
    let mut outcome = RemovalOutcome::default();
    assert_eq!(outcome.failure_summary(), None);

    outcome.absorb(Ok(RemovalOutcome {
        freed_bytes: 10,
        failures: Vec::new(),
    }));
    for i in 0..5 {
        outcome.absorb(Err(CleanerError::InvalidConfig(format!("entry-{i}"))));
    }
    outcome.absorb(Ok(RemovalOutcome {
        freed_bytes: 5,
        failures: Vec::new(),
    }));

    assert_eq!(outcome.freed_bytes, 15);
    let summary = outcome.failure_summary().expect("failures");
    assert!(summary.contains("entry-2"));
    assert!(!summary.contains("entry-3"));
    assert!(summary.ends_with("and 2 more entries could not be removed"));
}

#[test]
fn clearing_a_subdirectory_swapped_for_a_symlink_never_leaves_the_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("cache");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.txt"), b"important").unwrap();
    let swapped = root.join("subdir");
    symlink(&outside, &swapped).unwrap();

    let outcome = super::remove::remove_children(&swapped, &root, &|_| false).unwrap();
    assert!(outside.join("keep.txt").exists());
    assert_eq!(outcome.freed_bytes, 0);
    assert!(matches!(
        outcome.failures.as_slice(),
        [CleanerError::UnsafePath { .. }]
    ));
}

#[test]
fn measured_size_ignores_sparse_holes_and_links_that_outlive_the_tree() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cache = dir.path().join("cache");
    let project = dir.path().join("project");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&project).unwrap();

    let sparse = fs::File::create(cache.join("sparse.img")).unwrap();
    sparse.set_len(1 << 30).unwrap();
    assert!(measure_path_bytes(&cache) < 1 << 20);
    fs::remove_file(cache.join("sparse.img")).unwrap();

    // Both links inside the tree: the data is freed once.
    fs::write(cache.join("a.bin"), vec![1u8; 1000]).unwrap();
    fs::hard_link(cache.join("a.bin"), cache.join("b.bin")).unwrap();
    assert_eq!(measure_path_bytes(&cache), 1000);
    match inspect_user_clean_dir(&cache, dir.path(), "cache", |_| false) {
        DirInspectOutcome::Safe(info) => assert_eq!(info.bytes, 1000),
        other => panic!("expected Safe outcome, got {other:?}"),
    }

    // Links split across the paths of one item are all removed together.
    let second = dir.path().join("second");
    fs::create_dir_all(&second).unwrap();
    fs::rename(cache.join("b.bin"), second.join("b.bin")).unwrap();
    assert_eq!(measure_path_bytes(&cache), 0);
    assert_eq!(
        measure_paths_cancellable(&[cache.clone(), second.clone()], &CancelToken::new()).unwrap(),
        1000
    );
    fs::rename(second.join("b.bin"), cache.join("b.bin")).unwrap();

    // A third link elsewhere keeps the data alive, so deleting the tree frees nothing.
    fs::hard_link(cache.join("a.bin"), project.join("a.bin")).unwrap();
    assert_eq!(measure_path_bytes(&cache), 0);

    // Overlapping paths must not count one link twice and mistake it for the outside one.
    let nested = cache.join("nested");
    fs::create_dir_all(&nested).unwrap();
    fs::remove_file(cache.join("b.bin")).unwrap();
    fs::rename(cache.join("a.bin"), nested.join("a.bin")).unwrap();
    assert_eq!(
        measure_paths_cancellable(&[nested, cache], &CancelToken::new()).unwrap(),
        0
    );

    // A symlink counts as the link itself, never as its target.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&second, &link).unwrap();
    fs::write(second.join("big.bin"), vec![1u8; 100_000]).unwrap();
    assert_eq!(
        measure_paths_cancellable([&link], &CancelToken::new()).unwrap(),
        measure_path_bytes(&link)
    );
}
