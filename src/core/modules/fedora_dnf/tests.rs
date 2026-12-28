use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use crate::core::types::OptInKind;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn scans_dnf5_via_dnf_version_warns_on_legacy_dnf4_dir_and_keeps_autoremove_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let dnf5_dir = home.join("var_cache_libdnf5");
    let dnf4_dir = home.join("var_cache_dnf");
    fs::create_dir_all(dnf5_dir.join("fedora-abc")).unwrap();
    fs::create_dir_all(dnf4_dir.join("legacy")).unwrap();
    fs::write(dnf5_dir.join("fedora-abc/pkg.rpm"), vec![0u8; 4096]).unwrap();
    fs::write(dnf4_dir.join("legacy/old.rpm"), vec![0u8; 2048]).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command(
                "dnf",
                &["--version"],
                Ok(CommandOutput::ok("dnf5 version 5.2.6.2\n")),
            )
            .on_command(
                "dnf",
                &[
                    "--cacheonly",
                    "repoquery",
                    "--unneeded",
                    "--queryformat",
                    "%{name}\\t%{installsize}\\n",
                ],
                Ok(CommandOutput::ok(
                    "unused-lib\t1048576\nold-plugin\t524288\n",
                )),
            ),
    );

    let ctx = ScanContext::for_home(runner.clone(), home);
    let module = FedoraDnfModule::new();
    let scan = module.scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(scan.requires_root);
    assert!(
        scan.warnings
            .iter()
            .any(|w| w.contains("Legacy DNF4 cache"))
    );

    let cache5 = scan
        .items
        .iter()
        .find(|i| i.id == "fedora_dnf:cache_dnf5")
        .expect("dnf5 cache");
    assert_eq!(cache5.size_bytes, 4096);
    assert_eq!(cache5.risk_level, RiskLevel::Safe);
    assert!(cache5.selected_by_default);

    let auto = scan
        .items
        .iter()
        .find(|i| i.id == "fedora_dnf:autoremove")
        .expect("autoremove");
    assert_eq!(auto.size_bytes, 1_572_864);
    assert_eq!(auto.risk_level, RiskLevel::Caution);
    assert!(!auto.selected_by_default);

    // Default clean skips autoremove and runs only `dnf clean all`
    let default_clean = CleanContext::new(ctx.clone());
    let dry = module.clean(&default_clean, true).expect("dry");
    assert_eq!(dry.bytes_reclaimed, 4096);
    assert!(runner.recorded_privileged_batches().is_empty());

    let live = module.clean(&default_clean, false).expect("live");
    assert!(live.errors.is_empty());
    assert_eq!(live.bytes_reclaimed, 4096);
    let batches = runner.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].len(), 1);
    assert_eq!(batches[0][0].args, vec!["clean", "all"]);

    // Opt-in autoremove batches `dnf autoremove -y`
    let optin_clean = CleanContext::new(ctx).with_opt_in(OptInKind::DnfAutoremove);
    let live_opt = module.clean(&optin_clean, false).expect("optin live");
    assert!(live_opt.errors.is_empty());
    let batches2 = runner.recorded_privileged_batches();
    assert_eq!(batches2.len(), 2);
    assert!(
        batches2[1]
            .iter()
            .any(|c| c.program == "dnf" && c.args == ["autoremove", "-y"])
    );
}

#[test]
fn scans_fedora_dnf4_standalone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let dnf4_dir = home.join("var_cache_dnf");
    fs::create_dir_all(&dnf4_dir).unwrap();
    fs::write(dnf4_dir.join("updates.rpm"), vec![0u8; 8192]).unwrap();

    let runner = Arc::new(
        MockCommandRunner::new()
            .on_command("dnf", &["--version"], Ok(CommandOutput::ok("4.21.0\n")))
            .on_command(
                "dnf",
                &[
                    "--cacheonly",
                    "repoquery",
                    "--unneeded",
                    "--queryformat",
                    "%{name}\\t%{installsize}\\n",
                ],
                Ok(CommandOutput::ok("")),
            ),
    );
    let ctx = ScanContext::for_home(runner.clone(), home);
    let scan = FedoraDnfModule::new().scan(&ctx).expect("scan");
    assert!(scan.items.iter().any(|i| i.id == "fedora_dnf:cache_dnf4"));
    assert!(!scan.items.iter().any(|i| i.id == "fedora_dnf:cache_dnf5"));
}

#[test]
fn silverblue_protects_booted_pinned_staged_deployments_and_allows_unpinned_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let ostree_cache = home.join("var_cache_rpm_ostree");
    fs::create_dir_all(&ostree_cache).unwrap();
    fs::write(ostree_cache.join("repomd.solv"), vec![0u8; 16_384]).unwrap();

    let status_protected_only = r#"{
        "deployments": [
            {"booted": true, "pinned": false, "staged": false, "version": "41.20261209.0"},
            {"booted": false, "pinned": true, "staged": false, "version": "41.20261101.0"},
            {"booted": false, "pinned": false, "staged": true, "version": "41.20261210.0"}
        ]
    }"#;
    let runner_protected = Arc::new(MockCommandRunner::new().on_command(
        "rpm-ostree",
        &["status", "--json"],
        Ok(CommandOutput::ok(status_protected_only)),
    ));
    let mut ctx_prot = ScanContext::for_home(runner_protected, home.clone());
    ctx_prot.capabilities.is_ostree = true;
    let scan_prot = FedoraDnfModule::new().scan(&ctx_prot).expect("scan");
    assert!(
        scan_prot
            .items
            .iter()
            .any(|i| i.id == "fedora_dnf:ostree_metadata")
    );
    assert!(
        !scan_prot
            .items
            .iter()
            .any(|i| i.id == "fedora_dnf:ostree_rollback")
    );

    let status_with_rollback = r#"{
        "deployments": [
            {"booted": true, "pinned": false, "staged": false, "version": "41.20261209.0"},
            {"booted": false, "pinned": false, "staged": false, "version": "41.20261201.0"}
        ]
    }"#;
    let runner_rb = Arc::new(MockCommandRunner::new().on_command(
        "rpm-ostree",
        &["status", "--json"],
        Ok(CommandOutput::ok(status_with_rollback)),
    ));
    let mut ctx_rb = ScanContext::for_home(runner_rb.clone(), home);
    ctx_rb.capabilities.is_ostree = true;
    let module = FedoraDnfModule::new();
    let scan_rb = module.scan(&ctx_rb).expect("scan");
    let rb_item = scan_rb
        .items
        .iter()
        .find(|i| i.id == "fedora_dnf:ostree_rollback")
        .expect("rollback item");
    assert_eq!(rb_item.risk_level, RiskLevel::Caution);
    assert!(!rb_item.selected_by_default);

    let clean_ctx = CleanContext::new(ctx_rb).with_opt_in(OptInKind::OstreeRollback);
    let live = module.clean(&clean_ctx, false).expect("clean");
    assert!(live.errors.is_empty());
    let batches = runner_rb.recorded_privileged_batches();
    assert_eq!(batches.len(), 1);
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--base", "--repomd"])
    );
    assert!(
        batches[0]
            .iter()
            .any(|c| c.program == "rpm-ostree" && c.args == ["cleanup", "--rollback"])
    );
}

#[test]
fn reports_unavailable_when_no_fedora_tools_or_macos() {
    let ctx = ScanContext::for_home(Arc::new(MockCommandRunner::new()), PathBuf::from("/tmp"));
    assert!(!FedoraDnfModule::new().scan(&ctx).unwrap().available);

    let mac_ctx = ScanContext::for_macos_home(
        Arc::new(MockCommandRunner::new().with_available("dnf5")),
        PathBuf::from("/tmp"),
    );
    assert!(!FedoraDnfModule::new().scan(&mac_ctx).unwrap().available);
}

#[test]
fn parse_dnf_unneeded_ignores_banner_and_status_lines() {
    let output = "\
Loaded plugins: builddep, copr, versionlock
Cache was expired
Metadata expired
Complete!
-not-a-package\t123
Warning:\t999
valid-pkg\t4096
plain-pkg
libstdc++\t8192
";
    assert_eq!(
        FedoraDnfModule::parse_dnf_unneeded_output(output),
        vec![
            ("valid-pkg".to_string(), 4096),
            ("plain-pkg".to_string(), 0),
            ("libstdc++".to_string(), 8192),
        ]
    );
}

#[test]
fn does_not_offer_ostree_cleanup_on_non_ostree_host_with_binary_present() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(
        MockCommandRunner::new()
            .with_available("dnf5")
            .with_available("rpm-ostree")
            .on_command(
                "rpm-ostree",
                &["status", "--json"],
                Ok(CommandOutput::ok(
                    r#"{"deployments":[{"booted":true,"version":"41.1"},{"booted":false,"version":"41.0"}]}"#,
                )),
            ),
    );
    let mut ctx = ScanContext::for_home(runner.clone(), dir.path().join("home"));
    ctx.paths.ostree_booted_path = dir.path().join("missing-ostree-booted");
    ctx.capabilities.is_ostree = false;

    let scan = FedoraDnfModule::new().scan(&ctx).expect("scan");
    assert!(scan.available);
    assert!(
        !scan
            .items
            .iter()
            .any(|i| i.id.starts_with("fedora_dnf:ostree_"))
    );
    assert!(
        !runner
            .recorded_commands()
            .iter()
            .any(|(p, _)| p == "rpm-ostree")
    );
}
