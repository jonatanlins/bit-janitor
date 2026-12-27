use crate::core::error::{CleanerError, Result};
use crate::core::format::format_sample_list;
use serde::Deserialize;

/// Summary of an `rpm-ostree` deployment parsed from `rpm-ostree status --json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OstreeDeployment {
    #[serde(default)]
    pub booted: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub staged: bool,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub checksum: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RpmOstreeStatus {
    #[serde(default)]
    deployments: Vec<OstreeDeployment>,
}

/// Parses `<name>\t<installsize>` (or plain `<name>`) lines from `dnf repoquery --unneeded`.
pub(super) fn parse_dnf_unneeded_output(output: &str) -> Vec<(String, u64)> {
    let mut pkgs = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with("Updating ")
            || line.starts_with("Last metadata ")
            || line.starts_with("Repositories ")
        {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let (name, size) = match parts.as_slice() {
            [name] => (*name, 0u64),
            [name, raw_size] => {
                let Ok(sz) = raw_size.parse::<u64>() else {
                    continue;
                };
                (*name, sz)
            }
            _ => continue,
        };
        if !is_valid_dnf_pkg_name(name) {
            continue;
        }
        pkgs.push((name.to_string(), size));
    }
    pkgs
}

fn is_valid_dnf_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.ends_with(':')
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~' | b'^')
        })
}

/// Parses `deployments` from `rpm-ostree status --json`.
pub(super) fn parse_rpm_ostree_deployments(raw_json: &str) -> Result<Vec<OstreeDeployment>> {
    let parsed: RpmOstreeStatus = serde_json::from_str(raw_json)
        .map_err(|e| CleanerError::ParseError(format!("invalid rpm-ostree status JSON: {e}")))?;
    Ok(parsed.deployments)
}

pub(super) fn format_pkg_sample(pkgs: &[(String, u64)]) -> String {
    let names: Vec<&str> = pkgs.iter().map(|(n, _)| n.as_str()).collect();
    format_sample_list(&names, 5)
}

pub(super) fn removable_ostree_versions(deployments: &[OstreeDeployment]) -> Vec<String> {
    deployments
        .iter()
        .filter(|d| !d.booted && !d.pinned && !d.staged)
        .map(|d| {
            d.version
                .clone()
                .or_else(|| d.checksum.as_ref().map(|c| c.chars().take(12).collect()))
                .unwrap_or_else(|| "deployment".to_string())
        })
        .collect()
}
