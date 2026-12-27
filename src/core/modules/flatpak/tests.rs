use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_unused_output_ignoring_pinned_notices_and_empty_state() {
    assert!(FlatpakModule::parse_flatpak_unused_output("Nothing unused to uninstall\n").is_empty());

    let sample = "\
These runtimes in installation 'user' are pinned and won't be removed; see flatpak-pin(1):
  runtime/org.freedesktop.Platform/x86_64/22.08

        ID                                             Branch          Op
 1. [-] org.freedesktop.Platform                       23.08           r
 2.     org.freedesktop.Platform.GL.default            23.08           r

Proceed with these changes to the user installation? [Y/n]: n
";
    let refs = FlatpakModule::parse_flatpak_unused_output(sample);
    assert_eq!(
        refs,
        vec![
            ("org.freedesktop.Platform".to_string(), "23.08".to_string()),
            (
                "org.freedesktop.Platform.GL.default".to_string(),
                "23.08".to_string()
            ),
        ]
    );
}

#[test]
fn parses_runtime_sizes_with_tabs_and_nbsp() {
    let out = "org.freedesktop.Platform\t23.08\t642.5\u{a0}MB\norg.kde.Platform\t6.7\t1.1 GB\n";
    let map = FlatpakModule::parse_flatpak_runtime_sizes(out);
    assert_eq!(
        map.get(&("org.freedesktop.Platform".to_string(), "23.08".to_string())),
        Some(&642_500_000)
    );
    assert_eq!(
        map.get(&("org.kde.Platform".to_string(), "6.7".to_string())),
        Some(&1_100_000_000)
    );
}

#[test]
fn scans_dry_runs_and_cleans_user_and_system_flatpaks_safely() {
    let dir = tempfile::tempdir().expect("tempdir");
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
                    "org.freedesktop.Platform\t23.08\t500 MB\n",
                )),
            )
            .on_command_status(
                "flatpak",
                &["uninstall", "--system", "--unused"],
                CommandOutput {
                    status_code: 1,
                    stdout: " 1. org.gnome.Platform 46 r\nProceed? [Y/n]: n\n".to_string(),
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
                Ok(CommandOutput::ok("org.gnome.Platform\t46\t800 MB\n")),
            ),
    );

    let ctx = ScanContext::for_home(runner.clone(), dir.path().to_path_buf());
    let module = FlatpakModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.requires_root);
    assert_eq!(scan.items.len(), 2);
    assert_eq!(scan.items[0].id, "flatpak:user:unused");
    assert!(!scan.items[0].requires_root);
    assert_eq!(scan.items[0].size_bytes, 500_000_000);
    assert_eq!(scan.items[1].id, "flatpak:system:unused");
    assert!(scan.items[1].requires_root);
    assert_eq!(scan.items[1].size_bytes, 800_000_000);

    // Dry-run never invokes `-y` or privileged batch
    let clean_ctx = CleanContext::new(ctx);
    let dry = module.clean(&clean_ctx, true).expect("dry-run");
    assert!(dry.errors.is_empty());
    assert_eq!(dry.bytes_reclaimed, 1_300_000_000);
    assert!(runner.recorded_privileged_batches().is_empty());
    assert!(
        !runner
            .recorded_commands()
            .iter()
            .any(|(_, args)| args.iter().any(|a| a == "-y"))
    );

    // Live clean: user runs unprivileged, system batches privileged
    let live = module.clean(&clean_ctx, false).expect("live clean");
    assert!(live.errors.is_empty());
    assert!(runner.recorded_commands().iter().any(|(p, a)| {
        p == "flatpak" && a == &["uninstall", "--user", "--unused", "-y", "--noninteractive"]
    }));
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(
        batches[0][0].args,
        vec![
            "uninstall",
            "--system",
            "--unused",
            "-y",
            "--noninteractive"
        ]
    );
}

#[test]
fn reports_unavailable_when_flatpak_missing_or_macos() {
    let runner = Arc::new(MockCommandRunner::new());
    let linux_ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
    let rep_linux = FlatpakModule::new().scan(&linux_ctx).expect("scan");
    assert!(!rep_linux.available);

    let mac_ctx = ScanContext::for_macos_home(
        Arc::new(MockCommandRunner::new().with_available("flatpak")),
        PathBuf::from("/tmp"),
    );
    let rep_mac = FlatpakModule::new().scan(&mac_ctx).expect("scan");
    assert!(!rep_mac.available);
}
