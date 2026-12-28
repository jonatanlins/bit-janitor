use bit_janitor::core::Engine;
use bit_janitor::core::command::{CommandSpec, MockCommandRunner};
use bit_janitor::core::platform::{HostPaths, LinuxDistro, OsReleaseInfo};
use bit_janitor::core::privilege::PrivilegedTaskOutcome;
use bit_janitor::core::selection::CleanupSelection;
use bit_janitor::core::session::{ModuleCleanSession, PendingAction};
use bit_janitor::core::types::{
    ActionStatus, CleanContext, CleanReport, CleanerModule, ItemSelection, ModuleCategory,
    OptInKind, RetentionMode, RiskLevel, ScanContext, ScanItem, ScanReport,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn platform_detection_and_capability_registry_contract() {
    let osr = OsReleaseInfo::parse(
        r#"
# comment
ID="opensuse-tumbleweed"
ID_LIKE="opensuse suse"
PRETTY_NAME="openSUSE \"Tumbleweed\""
VARIANT_ID='desktop'
"#,
    );
    assert_eq!(osr.classify_distro(), LinuxDistro::OpenSuse);
    assert_eq!(osr.pretty_name.as_deref(), Some("openSUSE \"Tumbleweed\""));
    assert_eq!(osr.variant_id.as_deref(), Some("desktop"));

    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("relative/path"))),
        None
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/a/../b"))),
        None
    );
    assert_eq!(
        HostPaths::resolve_optional_abs_dir(Some(OsStr::new("/opt/cache"))),
        Some(PathBuf::from("/opt/cache"))
    );
    assert_eq!(
        HostPaths::resolve_safe_username(Some("alice")),
        Some("alice".to_string())
    );
    assert_eq!(HostPaths::resolve_safe_username(Some("../root")), None);
    assert_eq!(HostPaths::resolve_safe_username(Some("a/b")), None);

    // Exact 16-module catalog order
    let all_ids: Vec<&str> = Engine::all_modules()
        .modules()
        .iter()
        .map(|m| m.id())
        .collect();
    assert_eq!(
        all_ids,
        vec![
            "generations",
            "nix_store",
            "fedora_dnf",
            "arch_pacman",
            "opensuse_zypper",
            "snapper",
            "flatpak",
            "coredumps",
            "homebrew",
            "xcode",
            "apfs_snapshots",
            "macos_caches",
            "containers",
            "dev_caches",
            "system_temp",
            "trash",
        ]
    );
}

#[test]
fn selection_and_standalone_session_contract() {
    let report = ScanReport {
        module_id: "m".into(),
        module_name: "Mod".into(),
        module_description: "desc".into(),
        category: ModuleCategory::System,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Moderate,
        requires_root: true,
        available: true,
        unavailable_reason: None,
        items: vec![
            ScanItem {
                id: "m:safe".into(),
                title: "Safe item".into(),
                description: String::new(),
                path: None,
                size_bytes: 100,
                size_estimated: false,
                risk_level: RiskLevel::Safe,
                selected_by_default: true,
                opt_in: None,
                requires_root: false,
            },
            ScanItem {
                id: "m:caution".into(),
                title: "Caution item".into(),
                description: String::new(),
                path: None,
                size_bytes: 300,
                size_estimated: true,
                risk_level: RiskLevel::Caution,
                selected_by_default: false,
                opt_in: Some(OptInKind::DnfAutoremove),
                requires_root: true,
            },
        ],
        warnings: vec![],
    };

    let mut sel = CleanupSelection::from_reports_with_selection(
        vec![report.clone()],
        &ItemSelection::default(),
    );
    assert_eq!(sel.summary().selected_bytes, 100);
    assert!(!sel.summary().has_caution);
    assert!(!sel.summary().requires_root);

    // toggle_category(true) skips Caution
    sel.clear_category("m");
    assert_eq!(sel.summary().selected_item_count, 0);
    sel.toggle_category("m", true);
    assert_eq!(sel.summary().selected_item_count, 1);
    assert!(!sel.is_item_selected("m", "m:caution"));

    // select_all_category includes Caution
    sel.select_all_category("m");
    let sum = sel.summary();
    assert_eq!(sum.selected_item_count, 2);
    assert_eq!(sum.selected_bytes, 400);
    assert!(sum.has_caution);
    assert!(sum.requires_root);
    assert_eq!(sum.caution_titles, vec!["Caution item".to_string()]);
    assert_eq!(
        sel.to_item_selection(),
        ItemSelection::Explicit(HashSet::from(["m:safe".into(), "m:caution".into()]))
    );

    // Standalone ModuleCleanSession privileged reconciliation
    struct StubMod;
    impl CleanerModule for StubMod {
        fn id(&self) -> &'static str {
            "stub"
        }
        fn name(&self) -> &'static str {
            "Stub"
        }
        fn description(&self) -> &'static str {
            "stub"
        }
        fn risk_level(&self) -> RiskLevel {
            RiskLevel::Safe
        }
        fn requires_root(&self) -> bool {
            true
        }
        fn scan(&self, _ctx: &ScanContext) -> bit_janitor::core::error::Result<ScanReport> {
            unreachable!()
        }
        fn clean(
            &self,
            _ctx: &CleanContext,
            _dry_run: bool,
        ) -> bit_janitor::core::error::Result<CleanReport> {
            unreachable!()
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let runner = Arc::new(MockCommandRunner::new().on_privileged_tasks(|tasks| {
        assert_eq!(tasks.len(), 2);
        Ok(vec![
            PrivilegedTaskOutcome {
                task_index: 0,
                exit_code: 0,
                output: "done".into(),
            },
            PrivilegedTaskOutcome {
                task_index: 1,
                exit_code: 3,
                output: "failed".into(),
            },
        ])
    }));
    let ctx = CleanContext::new(ScanContext::for_home(runner, dir.path().to_path_buf()));
    let mut session = ModuleCleanSession::new(&StubMod, &ctx, false);
    session.submit_privileged(
        "ok task",
        vec![CommandSpec::new("true", Vec::<String>::new(), true)],
        vec![PendingAction {
            item_id: "stub:1".into(),
            description: "ok task".into(),
            bytes_reclaimed: 50,
            bytes_estimated: false,
        }],
        None,
    );
    session.submit_privileged(
        "bad task",
        vec![CommandSpec::new("false", Vec::<String>::new(), true)],
        vec![PendingAction {
            item_id: "stub:2".into(),
            description: "bad task".into(),
            bytes_reclaimed: 75,
            bytes_estimated: false,
        }],
        None,
    );
    let rep = session.finish();
    assert_eq!(rep.bytes_reclaimed, 50);
    assert_eq!(rep.actions[0].status, ActionStatus::Cleaned);
    assert!(matches!(rep.actions[1].status, ActionStatus::Failed(_)));
    assert_eq!(rep.errors.len(), 1);
}
