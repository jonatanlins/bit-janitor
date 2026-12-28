use super::NixStoreModule;
use super::gc_roots::parse_nix_freed_bytes;
use crate::core::command::CommandSpec;
use crate::core::error::{CleanerError, Result};
use crate::core::modules::nix_common::{append_daemon_hint_if_needed, resolve_nix_bin};
use crate::core::safety::safe_remove_file_under;
use crate::core::session::ModuleCleanSession;
use crate::core::types::{CleanContext, CleanReport, ScanItem};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

struct SelectedNixActions {
    gc_item: Option<ScanItem>,
    optimise_item: Option<ScanItem>,
    gc_root_items: Vec<ScanItem>,
}

pub(super) fn clean_nix_store(
    module: &NixStoreModule,
    ctx: &CleanContext,
    dry_run: bool,
) -> Result<CleanReport> {
    let (report, mut session) = ModuleCleanSession::start(module, ctx, dry_run)?;

    if !report.available {
        return Ok(session.finish());
    }

    let selected = partition_selected_items(ctx, &report.items);

    // When `nix-collect-garbage` will also run in live mode, avoid double-counting closure
    // estimates on symlink deletion because `nix-collect-garbage` reports actual freed bytes.
    let gc_will_run_live = !dry_run && selected.gc_item.is_some();

    for item in &selected.gc_root_items {
        clean_gc_root_item(
            item,
            &ctx.scan.paths.home_dir,
            gc_will_run_live,
            &mut session,
        );
    }

    if let Some(gc_item) = selected.gc_item {
        let gc_prog = resolve_nix_bin(
            ctx.scan.runner.as_ref(),
            &ctx.scan.paths.home_dir,
            &ctx.scan.paths.xdg_state_home,
            "nix-collect-garbage",
        )
        .unwrap_or_else(|| "nix-collect-garbage".to_string());
        let spec = CommandSpec::new(gc_prog, Vec::<String>::new(), false);
        run_nix_command_item(ctx, gc_item, &spec, &mut session);
    }

    if let Some(opt_item) = selected.optimise_item {
        let nix_prog = resolve_nix_bin(
            ctx.scan.runner.as_ref(),
            &ctx.scan.paths.home_dir,
            &ctx.scan.paths.xdg_state_home,
            "nix",
        )
        .unwrap_or_else(|| "nix".to_string());
        let spec = CommandSpec::new(
            nix_prog,
            [
                "--extra-experimental-features",
                "nix-command",
                "store",
                "optimise",
            ],
            false,
        );
        run_nix_command_item(ctx, opt_item, &spec, &mut session);
    }

    Ok(session.finish())
}

fn partition_selected_items(ctx: &CleanContext, items: &[ScanItem]) -> SelectedNixActions {
    let mut selected = SelectedNixActions {
        gc_item: None,
        optimise_item: None,
        gc_root_items: Vec::new(),
    };

    for item in items {
        if !ctx.is_selected(item) {
            continue;
        }
        if item.id == "nix_store:gc" {
            selected.gc_item = Some(item.clone());
        } else if item.id == "nix_store:optimise" {
            selected.optimise_item = Some(item.clone());
        } else if item.id.starts_with("nix_store:gc_root:") {
            selected.gc_root_items.push(item.clone());
        }
    }

    selected
}

fn clean_gc_root_item(
    item: &ScanItem,
    home_dir: &Path,
    gc_will_run_live: bool,
    session: &mut ModuleCleanSession,
) {
    let Some(link_path) = &item.path else {
        return;
    };
    if !verify_gc_root_symlink(link_path, item, session) {
        return;
    }

    let rm_cmd = format!("rm {}", link_path.display());
    if session.dry_run() {
        session.record_dry_run(
            item.id.clone(),
            item.title.clone(),
            item.size_bytes,
            item.size_estimated,
            Some(rm_cmd),
            format!(
                "[dry-run] Would remove GC root symlink: {}",
                link_path.display()
            ),
        );
        return;
    }

    remove_gc_root_live(link_path, home_dir, item, gc_will_run_live, session);
}

fn remove_gc_root_live(
    link_path: &Path,
    home_dir: &Path,
    item: &ScanItem,
    gc_will_run_live: bool,
    session: &mut ModuleCleanSession,
) {
    let rm_cmd = format!("rm {}", link_path.display());
    match safe_remove_file_under(link_path, home_dir) {
        Ok(()) => {
            let reported_bytes = if gc_will_run_live { 0 } else { item.size_bytes };
            session.record_cleaned(
                item.id.clone(),
                item.title.clone(),
                reported_bytes,
                item.size_estimated || gc_will_run_live,
                Some(rm_cmd),
                format!("Removed orphan GC root symlink: {}", link_path.display()),
            );
        }
        Err(CleanerError::Io { ref source, .. }) if source.kind() == ErrorKind::NotFound => {
            session.log(format!(
                "Skipped GC root symlink (already removed): {}",
                link_path.display()
            ));
            session.record_skipped(
                item.id.clone(),
                item.title.clone(),
                item.size_estimated,
                Some(rm_cmd),
            );
        }
        Err(err) => {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                true,
                Some(rm_cmd),
                err.to_string(),
            );
        }
    }
}

fn verify_gc_root_symlink(
    link_path: &Path,
    item: &ScanItem,
    session: &mut ModuleCleanSession,
) -> bool {
    let meta = match fs::symlink_metadata(link_path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            session.log(format!(
                "Skipped GC root symlink (already removed): {}",
                link_path.display()
            ));
            session.record_skipped(
                item.id.clone(),
                item.title.clone(),
                item.size_estimated,
                None,
            );
            return false;
        }
        Err(err) => {
            session.record_failed(
                item.id.clone(),
                item.title.clone(),
                true,
                None,
                format!("Cannot inspect GC root {}: {err}", link_path.display()),
            );
            return false;
        }
    };

    let valid_gc_root = meta.file_type().is_symlink()
        && fs::read_link(link_path)
            .map(|t| t.starts_with("/nix/store"))
            .unwrap_or(false);

    if !valid_gc_root {
        session.record_failed(
            item.id.clone(),
            item.title.clone(),
            true,
            None,
            format!(
                "Path is no longer a /nix/store symlink: {}",
                link_path.display()
            ),
        );
        return false;
    }

    true
}

fn run_nix_command_item(
    ctx: &CleanContext,
    item: ScanItem,
    spec: &CommandSpec,
    session: &mut ModuleCleanSession,
) {
    let cmd_display = spec.display_command();
    if session.dry_run() {
        session.record_dry_run(
            item.id,
            item.title,
            0,
            true,
            Some(cmd_display.clone()),
            format!("[dry-run] Would execute: {cmd_display}"),
        );
        return;
    }

    let arg_refs: Vec<&str> = spec.args.iter().map(String::as_str).collect();
    match ctx.scan.runner.run(&spec.program, &arg_refs) {
        Ok(out) => {
            let combined = out.combined();
            let freed = parse_nix_freed_bytes(&combined);
            session.record_cleaned(
                item.id,
                item.title,
                freed,
                freed == 0,
                Some(cmd_display.clone()),
                format!("Executed: {cmd_display}"),
            );
            if !combined.trim().is_empty() {
                session.log(combined.trim().to_string());
            }
        }
        Err(err) => {
            let msg = append_daemon_hint_if_needed(&err, ctx.scan.platform);
            session.record_failed(item.id, item.title, true, Some(cmd_display), msg);
        }
    }
}
