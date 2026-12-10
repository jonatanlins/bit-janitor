use crate::core::command::HostPlatform;
use crate::core::error::{CleanerError, Result};
use crate::core::safety::{
    assert_safe_direct_delete, measure_path_bytes, safe_remove_dir_all, safe_remove_dir_contents,
    safe_remove_file,
};
use crate::core::types::{
    ActionStatus, CleanActionResult, CleanContext, CleanReport, CleanerModule, RiskLevel,
    ScanContext, ScanItem, ScanReport,
};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const TRASH_SUBDIRS: &[&str] = &["files", "info", "expunged"];
const MACOS_TRASH_IGNORED_NAMES: &[&str] = &[".DS_Store", ".localized"];

/// Cleaner module for user Trash (`$XDG_DATA_HOME/Trash` on Linux, `~/.Trash` on macOS).
#[derive(Debug, Default)]
pub struct TrashModule;

impl TrashModule {
    pub fn new() -> Self {
        Self
    }

    fn trash_dir(ctx: &ScanContext) -> PathBuf {
        match ctx.platform {
            HostPlatform::Linux => ctx.xdg_data_home.join("Trash"),
            HostPlatform::MacOs => ctx.home_dir.join(".Trash"),
        }
    }

    fn inspect_subdir(sub: &Path, warnings: &mut Vec<String>) -> (usize, u64) {
        match fs::symlink_metadata(sub) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink or not a directory",
                    sub.display()
                ));
                return (0, 0);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (0, 0),
            Err(err) => {
                warnings.push(format!("Cannot inspect {}: {err}", sub.display()));
                return (0, 0);
            }
        }

        let entries = match fs::read_dir(sub) {
            Ok(rd) => rd,
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", sub.display()));
                return (0, 0);
            }
        };

        let mut count = 0usize;
        let mut bytes = 0u64;
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            count += 1;
            bytes = bytes.saturating_add(measure_path_bytes(&entry.path()));
        }

        (count, bytes)
    }

    fn inspect_directorysizes(path: &Path, warnings: &mut Vec<String>) -> u64 {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => meta.len(),
            Ok(_) => {
                warnings.push(format!(
                    "Skipping {} because it is a symlink or not a regular file",
                    path.display()
                ));
                0
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => 0,
            Err(err) => {
                warnings.push(format!("Cannot inspect {}: {err}", path.display()));
                0
            }
        }
    }

    fn clear_subdir(sub: &Path) -> Result<u64> {
        match fs::symlink_metadata(sub) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                safe_remove_dir_contents(sub)
            }
            Ok(_) => Ok(0),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(CleanerError::io(sub, err)),
        }
    }

    fn clear_directorysizes(path: &Path) -> Result<u64> {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                let len = meta.len();
                safe_remove_file(path)?;
                Ok(len)
            }
            Ok(_) => Ok(0),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(CleanerError::io(path, err)),
        }
    }

    fn empty_trash_dir(trash_dir: &Path) -> Result<u64> {
        let meta = fs::symlink_metadata(trash_dir).map_err(|e| CleanerError::io(trash_dir, e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CleanerError::UnsafePath {
                path: trash_dir.to_path_buf(),
                reason: "refusing to empty Trash through a symlink or non-directory".to_string(),
            });
        }

        // Remove `files/` first; abort before clearing `info/` on error so
        // un-deleted items retain their `.trashinfo` restore metadata.
        let mut freed = 0u64;
        for sub_name in TRASH_SUBDIRS {
            freed = freed.saturating_add(Self::clear_subdir(&trash_dir.join(sub_name))?);
        }
        freed = freed.saturating_add(Self::clear_directorysizes(
            &trash_dir.join("directorysizes"),
        )?);
        Ok(freed)
    }

    fn format_item_description(files_count: usize, trash_dir: &Path) -> String {
        match files_count {
            0 => format!(
                "Residual Trash metadata in {} (permanently deleted)",
                trash_dir.display()
            ),
            1 => format!("1 item in {} (permanently deleted)", trash_dir.display()),
            n => format!("{n} items in {} (permanently deleted)", trash_dir.display()),
        }
    }

    fn macos_fda_reason() -> String {
        "macOS denied access to ~/.Trash (grant Full Disk Access to BitJanitor or your terminal in System Settings -> Privacy & Security -> Full Disk Access to inspect and empty Trash)".to_string()
    }

    fn scan_macos_trash(&self, trash_dir: &Path) -> ScanReport {
        let mut items = Vec::new();
        let mut warnings = Vec::new();

        match fs::symlink_metadata(trash_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
            Ok(_) => {
                warnings.push(format!(
                    "Skipping Trash directory because {} is a symlink or not a directory",
                    trash_dir.display()
                ));
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: true,
                    unavailable_reason: None,
                    items,
                    warnings,
                };
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: true,
                    unavailable_reason: None,
                    items,
                    warnings,
                };
            }
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: false,
                    unavailable_reason: Some(Self::macos_fda_reason()),
                    items,
                    warnings,
                };
            }
            Err(err) => {
                warnings.push(format!("Cannot inspect {}: {err}", trash_dir.display()));
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: true,
                    unavailable_reason: None,
                    items,
                    warnings,
                };
            }
        }

        let entries = match fs::read_dir(trash_dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: false,
                    unavailable_reason: Some(Self::macos_fda_reason()),
                    items,
                    warnings,
                };
            }
            Err(err) => {
                warnings.push(format!("Cannot read {}: {err}", trash_dir.display()));
                return ScanReport {
                    module_id: self.id().to_string(),
                    module_name: self.name().to_string(),
                    module_description: self.description().to_string(),
                    risk_level: self.risk_level(),
                    requires_root: self.requires_root(),
                    available: true,
                    unavailable_reason: None,
                    items,
                    warnings,
                };
            }
        };

        let mut count = 0usize;
        let mut total_bytes = 0u64;
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let name = entry.file_name();
            if MACOS_TRASH_IGNORED_NAMES.contains(&name.to_string_lossy().as_ref()) {
                continue;
            }
            count += 1;
            total_bytes = total_bytes.saturating_add(measure_path_bytes(&entry.path()));
        }

        if count > 0 {
            items.push(ScanItem {
                id: "trash:user".to_string(),
                title: "User Trash".to_string(),
                description: Self::format_item_description(count, trash_dir),
                path: Some(trash_dir.to_path_buf()),
                size_bytes: total_bytes,
                size_estimated: false,
                risk_level: RiskLevel::Moderate,
                selected_by_default: true,
                requires_root: false,
            });
        }

        ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            risk_level: self.risk_level(),
            requires_root: self.requires_root(),
            available: true,
            unavailable_reason: None,
            items,
            warnings,
        }
    }

    fn empty_macos_trash_dir(trash_dir: &Path) -> Result<u64> {
        let meta = fs::symlink_metadata(trash_dir).map_err(|e| CleanerError::io(trash_dir, e))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(CleanerError::UnsafePath {
                path: trash_dir.to_path_buf(),
                reason: "refusing to empty Trash through a symlink or non-directory".to_string(),
            });
        }
        assert_safe_direct_delete(trash_dir)?;

        let mut freed = 0u64;
        let entries = fs::read_dir(trash_dir).map_err(|e| CleanerError::io(trash_dir, e))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| CleanerError::io(trash_dir, e))?;
            if entry.file_name().to_string_lossy() == ".localized" {
                continue;
            }
            let child = entry.path();
            assert_safe_direct_delete(&child)?;
            let child_bytes = measure_path_bytes(&child);
            let child_meta =
                fs::symlink_metadata(&child).map_err(|e| CleanerError::io(&child, e))?;
            if child_meta.is_dir() && !child_meta.file_type().is_symlink() {
                safe_remove_dir_all(&child)?;
            } else {
                safe_remove_file(&child)?;
            }
            freed = freed.saturating_add(child_bytes);
        }

        Ok(freed)
    }
}

impl CleanerModule for TrashModule {
    fn id(&self) -> &'static str {
        "trash"
    }

    fn name(&self) -> &'static str {
        "User Trash"
    }

    fn description(&self) -> &'static str {
        match HostPlatform::current() {
            HostPlatform::Linux => {
                "Permanently empties the user Trash directory ($XDG_DATA_HOME/Trash or ~/.local/share/Trash)"
            }
            HostPlatform::MacOs => "Permanently empties the macOS user Trash (~/.Trash)",
        }
    }

    fn risk_level(&self) -> RiskLevel {
        RiskLevel::Moderate
    }

    fn requires_root(&self) -> bool {
        false
    }

    fn scan(&self, ctx: &ScanContext) -> Result<ScanReport> {
        let trash_dir = Self::trash_dir(ctx);
        if ctx.platform == HostPlatform::MacOs {
            return Ok(self.scan_macos_trash(&trash_dir));
        }

        let mut items = Vec::new();
        let mut warnings = Vec::new();

        let inspect_root = match fs::symlink_metadata(&trash_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => true,
            Ok(_) => {
                warnings.push(format!(
                    "Skipping Trash directory because {} is a symlink or not a directory",
                    trash_dir.display()
                ));
                false
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                warnings.push(format!("Cannot inspect {}: {err}", trash_dir.display()));
                false
            }
        };

        if inspect_root {
            let (files_count, files_bytes) =
                Self::inspect_subdir(&trash_dir.join("files"), &mut warnings);
            let (info_count, info_bytes) =
                Self::inspect_subdir(&trash_dir.join("info"), &mut warnings);
            let (expunged_count, expunged_bytes) =
                Self::inspect_subdir(&trash_dir.join("expunged"), &mut warnings);
            let dirsizes_bytes =
                Self::inspect_directorysizes(&trash_dir.join("directorysizes"), &mut warnings);

            let total_bytes = files_bytes
                .saturating_add(info_bytes)
                .saturating_add(expunged_bytes)
                .saturating_add(dirsizes_bytes);
            let has_content =
                files_count > 0 || info_count > 0 || expunged_count > 0 || dirsizes_bytes > 0;

            if has_content {
                items.push(ScanItem {
                    id: "trash:user".to_string(),
                    title: "User Trash".to_string(),
                    description: Self::format_item_description(files_count, &trash_dir),
                    path: Some(trash_dir),
                    size_bytes: total_bytes,
                    size_estimated: false,
                    risk_level: RiskLevel::Moderate,
                    selected_by_default: true,
                    requires_root: false,
                });
            }
        }

        Ok(ScanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            module_description: self.description().to_string(),
            risk_level: self.risk_level(),
            requires_root: self.requires_root(),
            available: true,
            unavailable_reason: None,
            items,
            warnings,
        })
    }

    fn clean(&self, ctx: &CleanContext, dry_run: bool) -> Result<CleanReport> {
        let scan_report = self.scan(&ctx.scan)?;
        let mut actions = Vec::new();
        let mut logs = Vec::new();
        let mut errors = Vec::new();
        let mut bytes_reclaimed = 0u64;

        for item in &scan_report.items {
            if !ctx.is_selected(item) || item.id != "trash:user" {
                continue;
            }

            let trash_dir = Self::trash_dir(&ctx.scan);
            let cmd_note = format!("empty Trash at {}", trash_dir.display());

            if dry_run {
                logs.push(format!("[dry-run] Would {cmd_note}"));
                bytes_reclaimed = bytes_reclaimed.saturating_add(item.size_bytes);
                actions.push(CleanActionResult {
                    item_id: item.id.clone(),
                    description: item.title.clone(),
                    bytes_reclaimed: item.size_bytes,
                    bytes_estimated: false,
                    command: Some(cmd_note),
                    status: ActionStatus::DryRun,
                });
            } else {
                let empty_res = match ctx.scan.platform {
                    HostPlatform::Linux => Self::empty_trash_dir(&trash_dir),
                    HostPlatform::MacOs => Self::empty_macos_trash_dir(&trash_dir),
                };
                match empty_res {
                    Ok(freed) => {
                        logs.push(format!("Emptied Trash: {}", trash_dir.display()));
                        bytes_reclaimed = bytes_reclaimed.saturating_add(freed);
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: freed,
                            bytes_estimated: false,
                            command: Some(cmd_note),
                            status: ActionStatus::Cleaned,
                        });
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        errors.push(msg.clone());
                        actions.push(CleanActionResult {
                            item_id: item.id.clone(),
                            description: item.title.clone(),
                            bytes_reclaimed: 0,
                            bytes_estimated: false,
                            command: Some(cmd_note),
                            status: ActionStatus::Failed(msg),
                        });
                    }
                }
            }
        }

        Ok(CleanReport {
            module_id: self.id().to_string(),
            module_name: self.name().to_string(),
            dry_run,
            actions,
            bytes_reclaimed,
            logs,
            errors,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::command::MockCommandRunner;
    use std::os::unix::fs::symlink;
    use std::sync::Arc;

    fn test_scan_ctx(home: &Path) -> ScanContext {
        ScanContext::for_home(Arc::new(MockCommandRunner::new()), home.to_path_buf())
    }

    #[test]
    fn scan_returns_empty_when_trash_missing_or_empty() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        let ctx = test_scan_ctx(home);
        let module = TrashModule::new();

        // Missing Trash directory
        let missing_report = module.scan(&ctx).expect("scan missing");
        assert!(missing_report.available);
        assert!(missing_report.items.is_empty());
        assert!(missing_report.warnings.is_empty());

        // Empty Freedesktop Trash subdirectories
        let trash = home.join(".local/share/Trash");
        fs::create_dir_all(trash.join("files")).unwrap();
        fs::create_dir_all(trash.join("info")).unwrap();
        fs::create_dir_all(trash.join("expunged")).unwrap();

        let empty_report = module.scan(&ctx).expect("scan empty");
        assert!(empty_report.available);
        assert!(empty_report.items.is_empty());
        assert!(empty_report.warnings.is_empty());
    }

    #[test]
    fn scans_dry_runs_and_empties_user_trash_preserving_subdirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        let trash = home.join(".local/share/Trash");
        let files_dir = trash.join("files");
        let info_dir = trash.join("info");
        let expunged_dir = trash.join("expunged");

        fs::create_dir_all(files_dir.join("nested-dir")).unwrap();
        fs::create_dir_all(&info_dir).unwrap();
        fs::create_dir_all(&expunged_dir).unwrap();

        let trashed_file = files_dir.join("photo.png");
        let nested_file = files_dir.join("nested-dir/doc.txt");
        let info_file = info_dir.join("photo.png.trashinfo");
        let expunged_file = expunged_dir.join("staged.bin");
        let dirsizes_file = trash.join("directorysizes");

        fs::write(&trashed_file, vec![0u8; 2048]).unwrap();
        fs::write(&nested_file, vec![0u8; 1024]).unwrap();
        fs::write(&info_file, vec![0u8; 120]).unwrap();
        fs::write(&expunged_file, vec![0u8; 512]).unwrap();
        fs::write(&dirsizes_file, vec![0u8; 64]).unwrap();

        let expected_total = 2048 + 1024 + 120 + 512 + 64;
        let ctx = test_scan_ctx(home);
        let module = TrashModule::new();

        let scan_report = module.scan(&ctx).expect("scan");
        assert_eq!(scan_report.items.len(), 1);
        let item = &scan_report.items[0];
        assert_eq!(item.id, "trash:user");
        assert_eq!(item.risk_level, RiskLevel::Moderate);
        assert!(item.selected_by_default);
        assert!(!item.requires_root);
        assert!(!item.size_estimated);
        assert_eq!(item.size_bytes, expected_total);
        assert!(item.description.contains("2 items in "));

        let clean_ctx = CleanContext::new(ctx.clone());

        // Dry-run does not modify filesystem
        let dry_report = module.clean(&clean_ctx, true).expect("dry-run");
        assert_eq!(dry_report.bytes_reclaimed, expected_total);
        assert_eq!(dry_report.actions.len(), 1);
        assert_eq!(dry_report.actions[0].status, ActionStatus::DryRun);
        assert!(trashed_file.exists());
        assert!(nested_file.exists());
        assert!(info_file.exists());
        assert!(expunged_file.exists());
        assert!(dirsizes_file.exists());

        // Live clean empties contents while keeping files/, info/, expunged/ dirs intact
        let live_report = module.clean(&clean_ctx, false).expect("live clean");
        assert!(live_report.errors.is_empty());
        assert_eq!(live_report.bytes_reclaimed, expected_total);
        assert_eq!(live_report.actions.len(), 1);
        assert_eq!(live_report.actions[0].status, ActionStatus::Cleaned);

        assert!(files_dir.is_dir());
        assert!(info_dir.is_dir());
        assert!(expunged_dir.is_dir());
        assert!(!trashed_file.exists());
        assert!(!nested_file.exists());
        assert!(!info_file.exists());
        assert!(!expunged_file.exists());
        assert!(!dirsizes_file.exists());

        // Re-scan after clean is empty
        let after_scan = module.scan(&ctx).expect("rescan");
        assert!(after_scan.items.is_empty());
    }

    #[test]
    fn detects_and_cleans_zero_byte_trashed_files_and_orphan_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        let trash = home.join(".local/share/Trash");
        let files_dir = trash.join("files");
        let info_dir = trash.join("info");

        fs::create_dir_all(&files_dir).unwrap();
        fs::create_dir_all(&info_dir).unwrap();

        // Zero-byte trashed file only (0 bytes total, 1 entry in files/)
        let zero_file = files_dir.join("empty.txt");
        fs::write(&zero_file, b"").unwrap();

        let ctx = test_scan_ctx(home);
        let module = TrashModule::new();
        let scan_zero = module.scan(&ctx).expect("scan zero-byte");
        assert_eq!(scan_zero.items.len(), 1);
        assert_eq!(scan_zero.items[0].size_bytes, 0);
        assert!(scan_zero.items[0].description.contains("1 item in "));

        let clean_ctx = CleanContext::new(ctx.clone());
        let clean_zero = module.clean(&clean_ctx, false).expect("clean zero-byte");
        assert!(clean_zero.errors.is_empty());
        assert!(!zero_file.exists());

        // Orphaned .trashinfo metadata with empty files/
        let orphan_info = info_dir.join("orphan.trashinfo");
        fs::write(&orphan_info, b"[Trash Info]\nPath=/tmp/orphan\n").unwrap();

        let scan_orphan = module.scan(&ctx).expect("scan orphan info");
        assert_eq!(scan_orphan.items.len(), 1);
        assert!(
            scan_orphan.items[0]
                .description
                .contains("Residual Trash metadata")
        );

        let clean_orphan = module.clean(&clean_ctx, false).expect("clean orphan info");
        assert!(clean_orphan.errors.is_empty());
        assert!(!orphan_info.exists());
    }

    #[test]
    fn handles_trashed_symlinks_without_following_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let home = root.join("home");
        let outside_target = root.join("important-user-file.txt");
        fs::write(&outside_target, vec![b'A'; 4096]).unwrap();

        let files_dir = home.join(".local/share/Trash/files");
        fs::create_dir_all(&files_dir).unwrap();
        let link_to_outside = files_dir.join("link-outside");
        let link_to_nix = files_dir.join("result");
        symlink(&outside_target, &link_to_outside).unwrap();
        symlink("/nix/store/fake-store-item", &link_to_nix).unwrap();

        let ctx = test_scan_ctx(&home);
        let module = TrashModule::new();
        let scan = module.scan(&ctx).expect("scan symlinks");
        assert_eq!(scan.items.len(), 1);
        // Should measure symlink sizes, never the 4096-byte external target
        assert!(scan.items[0].size_bytes < 4096);

        let clean_ctx = CleanContext::new(ctx);
        let report = module.clean(&clean_ctx, false).expect("clean symlinks");
        assert!(report.errors.is_empty());
        assert!(fs::symlink_metadata(&link_to_outside).is_err());
        assert!(fs::symlink_metadata(&link_to_nix).is_err());
        assert_eq!(fs::read(&outside_target).unwrap().len(), 4096);
    }

    #[test]
    fn refuses_symlinked_trash_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let home = root.join("home");
        let target_dir = root.join("do-not-delete");
        fs::create_dir_all(target_dir.join("files")).unwrap();
        fs::write(target_dir.join("files/keep.txt"), b"important").unwrap();

        // Case 1: Trash itself is a symlink
        let data_dir = home.join(".local/share");
        fs::create_dir_all(&data_dir).unwrap();
        let trash_link = data_dir.join("Trash");
        symlink(&target_dir, &trash_link).unwrap();

        let ctx = test_scan_ctx(&home);
        let module = TrashModule::new();
        let report = module.scan(&ctx).expect("scan symlinked Trash");
        assert!(report.items.is_empty());
        assert!(!report.warnings.is_empty());

        let clean_ctx = CleanContext::new(ctx.clone());
        let clean_res = module.clean(&clean_ctx, false).expect("clean symlinked");
        assert!(clean_res.actions.is_empty());
        assert!(target_dir.join("files/keep.txt").exists());

        // Case 2: Trash/files is a symlink
        fs::remove_file(&trash_link).unwrap();
        fs::create_dir_all(&trash_link).unwrap();
        symlink(target_dir.join("files"), trash_link.join("files")).unwrap();

        let sub_report = module.scan(&ctx).expect("scan symlinked files");
        assert!(sub_report.items.is_empty());
        assert!(!sub_report.warnings.is_empty());
        assert!(target_dir.join("files/keep.txt").exists());
    }

    #[test]
    fn macos_scans_and_empties_flat_trash_preserving_dir_and_localized_marker() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let home = root.join("home");
        let trash = home.join(".Trash");
        let nested_dir = trash.join("old-folder");
        let outside_target = root.join("important.txt");
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(&outside_target, vec![b'Z'; 4096]).unwrap();

        let trashed_file = trash.join("installer.dmg");
        let nested_file = nested_dir.join("notes.txt");
        let localized = trash.join(".localized");
        let ds_store = trash.join(".DS_Store");
        let trashed_link = trash.join("alias-to-outside");
        fs::write(&trashed_file, vec![0u8; 2048]).unwrap();
        fs::write(&nested_file, vec![0u8; 512]).unwrap();
        fs::write(&localized, b"").unwrap();
        fs::write(&ds_store, vec![0u8; 256]).unwrap();
        symlink(&outside_target, &trashed_link).unwrap();

        let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home);
        let module = TrashModule::new();

        let scan = module.scan(&ctx).expect("scan");
        assert!(scan.available);
        assert_eq!(scan.items.len(), 1);
        assert!(scan.items[0].description.contains("3 items in "));
        // Excludes .DS_Store/.localized and does not follow symlink target (4096 bytes)
        assert!(scan.items[0].size_bytes >= 2048 + 512);
        assert!(scan.items[0].size_bytes < 4096);

        let clean_ctx = CleanContext::new(ctx.clone());
        let dry = module.clean(&clean_ctx, true).expect("dry-run");
        assert_eq!(dry.actions[0].status, ActionStatus::DryRun);
        assert!(trashed_file.exists());

        let live = module.clean(&clean_ctx, false).expect("clean");
        assert!(live.errors.is_empty());
        assert_eq!(live.actions[0].status, ActionStatus::Cleaned);
        assert!(trash.is_dir());
        assert!(localized.exists());
        assert!(!trashed_file.exists());
        assert!(!nested_file.exists());
        assert!(fs::symlink_metadata(&trashed_link).is_err());
        assert_eq!(fs::read(&outside_target).unwrap().len(), 4096);

        let rescan = module.scan(&ctx).expect("rescan");
        assert!(rescan.items.is_empty());
    }

    #[test]
    fn macos_refuses_symlinked_trash_and_reports_tcc_permission_denied() {
        use crate::core::sys::is_running_as_root;
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let home = root.join("home");
        let real_target = root.join("keep-dir");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&real_target).unwrap();
        fs::write(real_target.join("keep.txt"), b"safe").unwrap();

        let trash_path = home.join(".Trash");
        symlink(&real_target, &trash_path).unwrap();

        let ctx = ScanContext::for_macos_home(Arc::new(MockCommandRunner::new()), home.clone());
        let module = TrashModule::new();
        let sym_scan = module.scan(&ctx).expect("scan symlinked ~/.Trash");
        assert!(sym_scan.available);
        assert!(sym_scan.items.is_empty());
        assert!(!sym_scan.warnings.is_empty());

        if !is_running_as_root() {
            fs::remove_file(&trash_path).unwrap();
            fs::create_dir_all(&trash_path).unwrap();
            fs::write(trash_path.join("item.txt"), b"x").unwrap();
            fs::set_permissions(&trash_path, fs::Permissions::from_mode(0o000)).unwrap();

            let denied_scan = module.scan(&ctx).expect("scan EPERM ~/.Trash");
            let _ = fs::set_permissions(&trash_path, fs::Permissions::from_mode(0o755));

            assert!(!denied_scan.available);
            assert!(
                denied_scan
                    .unavailable_reason
                    .as_deref()
                    .unwrap()
                    .contains("Full Disk Access")
            );
        }
    }
}
