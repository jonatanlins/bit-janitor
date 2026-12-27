use super::*;
use crate::core::command::{CommandOutput, MockCommandRunner};
use std::path::PathBuf;
use std::sync::Arc;

#[test]
fn parses_docker_ndjson_and_keeps_volumes_opt_in() {
    let docker_out = concat!(
        r#"{"Active":"8","Reclaimable":"13.92GB (58%)","Size":"23.94GB","TotalCount":"35","Type":"Images"}"#,
        "\n",
        r#"{"Active":"3","Reclaimable":"8.192kB (0%)","Size":"4.093GB","TotalCount":"8","Type":"Containers"}"#,
        "\n",
        r#"{"Active":"5","Reclaimable":"75.82MB (49%)","Size":"153.2MB","TotalCount":"10","Type":"Local Volumes"}"#,
        "\n",
        r#"{"Active":"0","Reclaimable":"11.6GB","Size":"17.88GB","TotalCount":"226","Type":"Build Cache"}"#,
        "\n"
    );

    let runner = Arc::new(MockCommandRunner::new().on_command(
        "docker",
        &["system", "df", "--format", "{{json .}}"],
        Ok(CommandOutput::ok(docker_out)),
    ));

    let ctx = ScanContext::for_home(runner, PathBuf::from("/tmp"));

    let report = ContainersModule::new().scan(&ctx).expect("scan");
    assert!(report.available);
    assert_eq!(report.items.len(), 4);

    let vol = report
        .items
        .iter()
        .find(|i| i.id == "containers:docker:volumes")
        .unwrap();
    assert_eq!(vol.risk_level, RiskLevel::Caution);
    assert!(!vol.selected_by_default);
    assert_eq!(vol.size_bytes, 75_820_000);
}

#[test]
fn parses_podman_json_array() {
    let podman_out = r#"[
        {"Type":"Images","TotalCount":4,"Active":1,"Size":"2.5GB","Reclaimable":"1.5GB (60%)"},
        {"Type":"Containers","TotalCount":1,"Active":1,"Size":"10MB","Reclaimable":"0B (0%)"}
    ]"#;
    let parsed = ContainersModule::parse_system_df(podman_out).expect("parse podman");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].0, "Images");
    assert_eq!(parsed[0].1, 1_500_000_000);
    assert_eq!(parsed[1].1, 0);
}

#[test]
fn handles_null_and_numeric_df_fields_and_does_not_overprune_unchecked_build_cache() {
    let numeric_or_null = r#"[
        {"Type":"Images","TotalCount":2,"Size":2048,"Reclaimable":1024},
        {"Type":"Containers","TotalCount":1,"Size":null,"Reclaimable":512},
        {"Type":"Build Cache","TotalCount":5,"Size":"500MB","Reclaimable":"500MB"}
    ]"#;
    let parsed = ContainersModule::parse_system_df(numeric_or_null).expect("parse numeric/null");
    assert_eq!(parsed[0].1, 1024);
    assert_eq!(parsed[1].1, 512);

    let runner = Arc::new(MockCommandRunner::new().on_command(
        "docker",
        &["system", "df", "--format", "{{json .}}"],
        Ok(CommandOutput::ok(numeric_or_null)),
    ));
    let scan_ctx = ScanContext::for_home(runner.clone(), PathBuf::from("/tmp"));
    // Select ONLY containers + images, explicitly leaving out build_cache
    let clean_ctx = CleanContext::new(scan_ctx).with_explicit_ids(HashSet::from([
        "containers:docker:containers".to_string(),
        "containers:docker:images".to_string(),
    ]));
    let report = ContainersModule::new()
        .clean(&clean_ctx, false)
        .expect("clean");
    assert!(report.errors.is_empty());

    let prune_cmds: Vec<Vec<String>> = runner
        .recorded_commands()
        .into_iter()
        .filter(|(p, a)| p == "docker" && a.iter().any(|s| s == "prune"))
        .map(|(_, a)| a)
        .collect();
    assert_eq!(
        prune_cmds,
        vec![
            vec!["container", "prune", "-f"],
            vec!["image", "prune", "-af"],
        ],
        "must prune containers before images without touching unchecked build cache or networks"
    );
}
