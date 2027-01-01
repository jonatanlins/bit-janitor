use super::apps::{
    dpkg_bytes, is_inside, pacman_bytes, rpm_bytes, same_app_references, visible_menu_entries,
};
use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::types::ScanItem;
use std::fs;
use std::path::PathBuf;

const GIB: u64 = 1024 * 1024 * 1024;

fn volume(total: u64, available: u64) -> DiskUsage {
    DiskUsage {
        total_bytes: total * GIB,
        available_bytes: available * GIB,
        used_bytes: (total - available) * GIB,
    }
}

#[test]
fn parts_always_add_up_to_the_disk_total() {
    let normal = DiskBreakdown::from_parts(volume(100, 40), 5, 20, 10);
    assert_eq!(normal.total_bytes(), 100 * GIB);
    assert_eq!(normal.system_bytes, 60 * GIB - 35);

    let oversized = DiskBreakdown::from_parts(volume(100, 40), 5 * GIB, 90 * GIB, 10 * GIB);
    assert_eq!(oversized.personal_bytes, 55 * GIB);
    assert_eq!(oversized.app_bytes, 0);
    assert_eq!(oversized.total_bytes(), 100 * GIB);
}

#[test]
fn volumes_in_one_pool_count_their_free_space_once() {
    assert_eq!(
        combine_volumes(&[volume(100, 40), volume(100, 40)]),
        volume(100, 40)
    );
    assert_eq!(
        combine_volumes(&[volume(60, 40), volume(70, 40)]),
        volume(90, 40)
    );
    assert_eq!(
        combine_volumes(&[volume(100, 40), volume(500, 300)]),
        volume(600, 340)
    );
}

#[test]
fn junk_is_split_between_home_apps_and_system() {
    let item = |id: &str, path: Option<&str>| {
        ScanItem::new(id, id, "", 10).with_optional_path(path.map(PathBuf::from))
    };
    let report = |module_id: &str, items| ScanReport {
        module_id: module_id.into(),
        module_name: String::new(),
        module_description: String::new(),
        category: Default::default(),
        retention_mode: Default::default(),
        risk_level: crate::core::types::RiskLevel::Safe,
        requires_root: false,
        available: true,
        unavailable_reason: None,
        items,
        warnings: Vec::new(),
    };
    let junk = JunkTotals::from_reports(
        &[
            report(
                "dev_caches",
                vec![
                    item("a", Some("/home/u/.cache/uv")),
                    item("b", Some("/var/tmp/x")),
                ],
            ),
            report("flatpak", vec![item("c", None)]),
        ],
        Path::new("/home/u"),
    );
    assert_eq!((junk.total, junk.in_home, junk.in_apps), (30, 10, 10));
}

#[test]
fn hidden_menu_entries_are_not_apps() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("a.desktop"), "[Desktop Entry]\n").unwrap();
    fs::write(dir.path().join("b.desktop"), "NoDisplay=true\n").unwrap();
    fs::write(dir.path().join("mimeinfo.cache"), "").unwrap();
    assert_eq!(
        visible_menu_entries(dir.path()).unwrap(),
        vec![dir.path().join("a.desktop")]
    );
}

#[test]
fn dpkg_and_rpm_count_each_package_once() {
    let entries = [PathBuf::from("/a.desktop"), PathBuf::from("/b: c.desktop")];
    let dpkg = MockCommandRunner::new()
        .on_command(
            "dpkg-query",
            &["-S", "/a.desktop", "/b: c.desktop"],
            Ok(CommandOutput::ok(
                "local diversion from: /a.desktop\nlocal diversion to: /a.distrib\n\
                 diversion by vlc from: /b: c.desktop\ngimp: /a.desktop\ngimp: /b: c.desktop\n",
            )),
        )
        .on_command(
            "dpkg-query",
            &["-W", "-f=${Installed-Size}\n", "gimp"],
            Ok(CommandOutput::ok("2048\n")),
        );
    assert_eq!(dpkg_bytes(&dpkg, &entries).unwrap(), 2048 * 1024);

    let rpm = MockCommandRunner::new().on_program(
        "rpm",
        Ok(CommandOutput::ok(
            "gimp\t500\ngimp\t500\nfile /x is not owned\n",
        )),
    );
    assert_eq!(rpm_bytes(&rpm, &entries).unwrap(), 500);
}

#[test]
fn pacman_sizes_come_from_packages_with_menu_entries() {
    let db = tempfile::tempdir().unwrap();
    for (name, file, size) in [
        ("gimp-3-1", "usr/share/applications/gimp.desktop", 700),
        ("zlib-1-1", "usr/lib/libz.so", 90),
        ("hidden-1-1", "usr/share/applications/hidden.desktop", 5),
    ] {
        let dir = db.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("files"), format!("%FILES%\n{file}\n")).unwrap();
        fs::write(dir.join("desc"), format!("%NAME%\nx\n\n%SIZE%\n{size}\n")).unwrap();
    }
    let visible = [PathBuf::from("/usr/share/applications/gimp.desktop")];
    assert_eq!(pacman_bytes(db.path(), &visible).unwrap(), 700);
}

#[test]
fn nix_references_keep_only_parts_of_the_same_app() {
    let hash = "a".repeat(32);
    let app = format!("/nix/store/{hash}-firefox-140.0");
    let unwrapped = format!("/nix/store/{hash}-firefox-unwrapped-140.0");
    let references = format!("{unwrapped}\n/nix/store/{hash}-glibc-2.40\n");
    assert_eq!(same_app_references(&app, &references), vec![unwrapped]);
}

#[test]
fn app_data_is_in_home_only_when_it_resolves_there() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let at = |path: &str| root.path().join(path);
    fs::create_dir_all(at("home/share/flatpak")).unwrap();
    fs::create_dir_all(at("external/flatpak")).unwrap();
    symlink(at("home"), at("home-link")).unwrap();
    symlink(at("external"), at("home/linked-share")).unwrap();

    assert!(is_inside(&at("home/share/flatpak"), &at("home-link")));
    assert!(!is_inside(&at("home/linked-share/flatpak"), &at("home")));
}
