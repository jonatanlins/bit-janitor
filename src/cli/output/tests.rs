use super::*;
use crate::core::platform::HostCapabilities;
use crate::core::types::ScanReport;

#[test]
fn unavailable_module_renders_na_without_root_or_byte_suffix() {
    let report = ScanReport {
        module_id: "generations".to_string(),
        module_name: "NixOS & Home Manager Generations".to_string(),
        module_description: "desc".to_string(),
        category: ModuleCategory::Nix,
        retention_mode: RetentionMode::None,
        risk_level: RiskLevel::Moderate,
        requires_root: false,
        available: false,
        unavailable_reason: Some(
            "Nix is not installed (no NixOS system or Home Manager profiles found)".to_string(),
        ),
        items: vec![],
        warnings: vec![],
    };

    let mut buf = Vec::new();
    write_scan_human(&mut buf, None, &[report]).expect("write scan human");
    let rendered = String::from_utf8(buf).expect("utf8");
    assert!(rendered.contains("[Moderate] NixOS & Home Manager Generations (generations) — N/A"));
    assert!(rendered.contains("Unavailable: Nix is not installed"));
    assert!(!rendered.contains("pkexec"));
}

#[test]
fn modules_human_and_json_render_capabilities_and_metadata() {
    use crate::core::platform::LinuxDistro;
    use crate::core::types::RetentionUnit;

    let mut caps = HostCapabilities::linux(LinuxDistro::OpenSuse);
    caps.has_zypper = true;
    caps.has_snapper = true;

    let mods = vec![
        ModuleDescriptor {
            id: "snapper".to_string(),
            short_name: "Snapper".to_string(),
            name: "Btrfs Snapper Snapshots".to_string(),
            category: ModuleCategory::System,
            risk_level: RiskLevel::Moderate,
            requires_root: true,
            retention_mode: RetentionMode::GenerationsAndAge {
                unit: RetentionUnit::Snapshots,
            },
            active_on_host: true,
            description: "Safely prunes old Snapper snapshots".to_string(),
        },
        ModuleDescriptor {
            id: "homebrew".to_string(),
            short_name: "Homebrew".to_string(),
            name: "Homebrew Cache & Cleanup".to_string(),
            category: ModuleCategory::PackageManager,
            risk_level: RiskLevel::Safe,
            requires_root: false,
            retention_mode: RetentionMode::None,
            active_on_host: false,
            description: "macOS Homebrew cache".to_string(),
        },
    ];

    let mut human = Vec::new();
    write_modules_human(&mut human, &caps, &mods, true).expect("human");
    let human_str = String::from_utf8(human).unwrap();
    assert!(human_str.contains("Btrfs Snapper Snapshots (snapper) [active] [root]"));
    assert!(human_str.contains("keep + min-age (snapshots)"));
    assert!(human_str.contains("Homebrew Cache & Cleanup (homebrew) [inactive]"));

    let json = render_modules_json(&caps, &mods).expect("json");
    assert!(json.contains("\"distro\": \"open_suse\""));
    assert!(json.contains("\"short_name\": \"Snapper\""));
    assert!(json.contains("\"active_on_host\": true"));
}
