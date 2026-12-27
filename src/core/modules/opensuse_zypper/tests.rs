use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_zypper_purge_kernels_dry_run_outputs() {
    assert_eq!(
        OpenSuseZypperModule::parse_zypper_purge_kernels_dry_run("Nothing to do.\n"),
        Some((0, 0))
    );

    let sample = "\
Reading installed packages...
The following 2 packages are going to be REMOVED:
  kernel-default-6.11.0-1.1  kernel-default-6.11.1-1.1

2 packages to remove.
After the operation, 312.5 MiB will be freed.
";
    assert_eq!(
        OpenSuseZypperModule::parse_zypper_purge_kernels_dry_run(sample),
        Some((2, (312.5 * 1024.0 * 1024.0_f64).round() as u64))
    );
}

#[test]
fn falls_back_to_rpm_multiversion_kernel_check_when_zypper_needs_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let zypp_dir = home.join("var_cache_zypp");
    fs::create_dir_all(zypp_dir.join("packages")).unwrap();
    fs::write(zypp_dir.join("packages/foo.rpm"), vec![0u8; 4096]).unwrap();

    let rpm_out = "\
kernel-default\t6.10.1-1.1\t100000000
kernel-default\t6.11.0-1.1\t120000000
kernel-default\t6.12.1-1.1\t130000000
kernel-longterm\t6.6.1-1.1\t90000000
";
    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command_status(
                "zypper",
                &[
                    "--non-interactive",
                    "--no-refresh",
                    "purge-kernels",
                    "--dry-run",
                ],
                CommandOutput {
                    status_code: 4,
                    stdout: String::new(),
                    stderr: "Root privileges are required for purging kernels.".to_string(),
                },
            )
            .on_command(
                "rpm",
                &[
                    "-qa",
                    "--qf",
                    "%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{SIZE}\\n",
                    "kernel-default",
                    "kernel-longterm",
                    "kernel-vanilla",
                    "kernel-rt",
                ],
                Ok(CommandOutput::ok(rpm_out)),
            ),
    );

    let ctx = ScanContext::for_home(runner.clone(), home);
    let module = OpenSuseZypperModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert_eq!(scan.items.len(), 2);
    let kernels = scan
        .items
        .iter()
        .find(|i| i.id == "opensuse_zypper:purge_kernels")
        .expect("kernels");
    assert_eq!(kernels.size_bytes, 100_000_000);
    assert_eq!(kernels.risk_level, RiskLevel::Moderate);

    let live = module.clean(&CleanContext::new(ctx), false).expect("clean");
    assert!(live.errors.is_empty());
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
}

#[test]
fn reports_unavailable_when_zypper_missing_or_macos() {
    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
    assert!(!OpenSuseZypperModule::new().scan(&ctx).unwrap().available);

    let mac_ctx = ScanContext::for_macos_home(
        Arc::new(MockCommandRunner::new().with_available("zypper")),
        PathBuf::from("/tmp"),
    );
    assert!(
        !OpenSuseZypperModule::new()
            .scan(&mac_ctx)
            .unwrap()
            .available
    );
}
