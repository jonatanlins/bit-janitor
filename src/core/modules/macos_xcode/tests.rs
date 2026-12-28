use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::os::unix::fs::symlink;
use std::sync::Arc;

#[test]
fn parses_simctl_unavailable_json_payload() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sim_data = dir.path().join("sim-uuid/data");
    fs::create_dir_all(&sim_data).unwrap();
    let json = format!(
        r#"{{
          "devices": {{
            "com.apple.CoreSimulator.SimRuntime.iOS-16-4": [
              {{"name": "iPhone 14", "udid": "UUID-1", "isAvailable": false, "dataPath": "{}"}},
              {{"name": "iPhone SE", "udid": "UUID-2", "isAvailable": false}}
            ]
          }}
        }}"#,
        sim_data.display()
    );
    let parsed = XcodeModule::parse_simctl_unavailable_json(&json).expect("parse simctl");
    assert_eq!(parsed.len(), 2);
    assert!(
        parsed
            .iter()
            .any(|(n, p)| n == "iPhone 14" && p.as_deref() == Some(sim_data.as_path()))
    );
    assert!(XcodeModule::parse_simctl_unavailable_json("{bad").is_err());
}

#[test]
fn treats_clt_only_mac_without_xcode_dir_as_unavailable_without_warnings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(MockCommandRunner::new().with_available("xcrun").on_command_status(
        "xcrun",
        &["simctl", "list", "devices", "unavailable", "-j"],
        CommandOutput {
            status_code: 72,
            stdout: String::new(),
            stderr: "xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH\n".to_string(),
        },
    ));
    let ctx = ScanContext::for_macos_home(runner, dir.path().join("Users/alice"));
    let scan = XcodeModule::new().scan(&ctx).expect("scan");
    assert!(!scan.available);
    assert!(scan.warnings.is_empty());
}

#[test]
fn cleans_derived_data_and_unavailable_simulators_while_keeping_archives_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let derived_file = home.join("Library/Developer/Xcode/DerivedData/MyApp-abc/Build.o");
    let archive_file =
        home.join("Library/Developer/Xcode/Archives/2026-12-01/App.xcarchive/Info.plist");
    let sim_dir = home.join("Library/Developer/CoreSimulator/Devices/OLD-UUID/data");
    fs::create_dir_all(derived_file.parent().unwrap()).unwrap();
    fs::create_dir_all(archive_file.parent().unwrap()).unwrap();
    fs::create_dir_all(&sim_dir).unwrap();
    fs::write(&derived_file, vec![0u8; 4096]).unwrap();
    fs::write(&archive_file, vec![0u8; 8192]).unwrap();
    fs::write(sim_dir.join("device.plist"), vec![0u8; 2048]).unwrap();

    let simctl_json = format!(
        r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-16-0":[{{"name":"iPhone 13","dataPath":"{}"}}]}}}}"#,
        sim_dir.display()
    );
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("xcrun")
            .on_command(
                "xcrun",
                &["simctl", "list", "devices", "unavailable", "-j"],
                Ok(CommandOutput::ok(&simctl_json)),
            )
            .on_command(
                "xcrun",
                &["simctl", "delete", "unavailable"],
                Ok(CommandOutput::ok("")),
            ),
    );

    let ctx = ScanContext::for_macos_home(runner.clone(), home.clone());
    let module = XcodeModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.items.len(), 3);
    let archives = scan
        .items
        .iter()
        .find(|i| i.id == "xcode:archives")
        .unwrap();
    assert_eq!(archives.risk_level, RiskLevel::Caution);
    assert!(!archives.selected_by_default);

    // Default clean clears DerivedData & unavailable simulators, leaves Archives intact
    let default_clean = module
        .clean(&CleanContext::new(ctx.clone()), false)
        .expect("default clean");
    assert!(default_clean.errors.is_empty());
    assert!(!derived_file.exists());
    assert!(archive_file.exists());
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(
        runner
            .recorded_commands()
            .iter()
            .any(|(prog, args)| prog == "xcrun" && args == &["simctl", "delete", "unavailable"])
    );

    // Opt-in clean removes Archives; mock `simctl delete unavailable` leaves sim_dir on disk,
    // so re-measurement accurately credits only the 8192 bytes actually deleted.
    let opt_ctx = CleanContext::new(ctx).with_opt_in(OptInKind::XcodeArchives);
    let opt_clean = module.clean(&opt_ctx, false).expect("opt clean");
    assert_eq!(opt_clean.bytes_reclaimed, 8192);
    assert!(!archive_file.exists());
}

#[test]
fn refuses_symlinked_xcode_subdirs_and_reports_unavailable_on_linux() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let outside = dir.path().join("precious");
    let keep = outside.join("file.o");
    fs::create_dir_all(&outside).unwrap();
    fs::write(&keep, b"keep").unwrap();
    fs::create_dir_all(home.join("Library/Developer/Xcode")).unwrap();
    symlink(&outside, home.join("Library/Developer/Xcode/DerivedData")).unwrap();

    let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
    let module = XcodeModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.items.is_empty());
    assert!(scan.warnings.iter().any(|w| w.contains("symlink")));
    let _ = module.clean(&CleanContext::new(ctx), false).unwrap();
    assert!(keep.exists());

    let linux_ctx = ScanContext::for_home(
        Arc::new(MockCommandRunner::new().with_available("xcrun")),
        PathBuf::from("/tmp"),
    );
    assert!(!module.scan(&linux_ctx).unwrap().available);
}

#[test]
fn respects_custom_xcode_dir_from_host_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let custom_xcode = home.join("CustomDev/Xcode");
    let derived_file = custom_xcode.join("DerivedData/App/build.o");
    fs::create_dir_all(derived_file.parent().unwrap()).unwrap();
    fs::write(&derived_file, vec![0u8; 3072]).unwrap();

    let mut ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
    ctx.paths.xcode_dir = custom_xcode;

    let module = XcodeModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.items.len(), 1);
    assert_eq!(scan.items[0].id, "xcode:derived_data");
    assert_eq!(scan.items[0].size_bytes, 3072);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 3072);
    assert!(!derived_file.exists());
}

#[test]
fn simulator_cleanup_reports_zero_when_device_dir_remains_on_disk() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("Users/alice");
    let sim_dir = dir.path().join("SimData/dev1");
    fs::create_dir_all(&sim_dir).unwrap();
    fs::write(sim_dir.join("disk.img"), vec![0u8; 4096]).unwrap();

    let json = format!(
        r#"{{"devices":{{"com.apple.CoreSimulator.SimRuntime.iOS-17-0":[{{"name":"iPhone","dataPath":"{}"}}]}}}}"#,
        sim_dir.display()
    );
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("xcrun")
            .on_command(
                "xcrun",
                &["simctl", "list", "devices", "unavailable", "-j"],
                Ok(CommandOutput::ok(json)),
            )
            .on_command(
                "xcrun",
                &["simctl", "delete", "unavailable"],
                Ok(CommandOutput::ok("")),
            ),
    );
    let ctx = ScanContext::for_macos_home(runner, home);
    let module = XcodeModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert_eq!(scan.items[0].size_bytes, 4096);

    let clean = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(clean.errors.is_empty());
    assert_eq!(clean.bytes_reclaimed, 0);
}
