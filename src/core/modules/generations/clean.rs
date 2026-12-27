use super::GenerationsModule;
use super::discovery::resolve_hm_dir;
use crate::core::command::CommandSpec;
use crate::core::error::Result;
use crate::core::modules::nix_common::{append_daemon_hint_if_needed, resolve_nix_bin};
use crate::core::session::{ModuleCleanSession, PendingAction};
use crate::core::types::{CleanContext, CleanReport, CleanerModule, ScanContext, ScanItem};

type SelectedGen = (u64, ScanItem);

pub(super) fn clean_generations(
    module: &GenerationsModule,
    ctx: &CleanContext,
    dry_run: bool,
) -> Result<CleanReport> {
    let report = module.scan(&ctx.scan)?;
    let mut session = ModuleCleanSession::new(module, ctx, dry_run);

    if !report.available {
        return Ok(session.finish());
    }

    let (selected_sys, selected_hm) = partition_selected_generations(ctx, &report.items);

    if !selected_hm.is_empty() {
        clean_hm_generations(&ctx.scan, &selected_hm, &mut session);
    }
    if !selected_sys.is_empty() {
        submit_system_generations(&ctx.scan, selected_sys, &mut session);
    }

    Ok(session.finish())
}

fn partition_selected_generations(
    ctx: &CleanContext,
    items: &[ScanItem],
) -> (Vec<SelectedGen>, Vec<SelectedGen>) {
    let mut selected_sys = Vec::new();
    let mut selected_hm = Vec::new();

    for item in items {
        if !ctx.is_selected(item) {
            continue;
        }
        if let Some(num_str) = item.id.strip_prefix("generations:system:") {
            if let Ok(num) = num_str.parse::<u64>() {
                selected_sys.push((num, item.clone()));
            }
        } else if let Some(num_str) = item.id.strip_prefix("generations:hm:")
            && let Ok(num) = num_str.parse::<u64>()
        {
            selected_hm.push((num, item.clone()));
        }
    }

    (selected_sys, selected_hm)
}

fn clean_hm_generations(
    ctx: &ScanContext,
    selected_hm: &[SelectedGen],
    session: &mut ModuleCleanSession,
) {
    let hm_dir = resolve_hm_dir(ctx).unwrap_or_else(|| ctx.paths.hm_profiles_dir.clone());
    let hm_profile = hm_dir.join("home-manager");
    let mut hm_nums: Vec<u64> = selected_hm.iter().map(|(n, _)| *n).collect();
    hm_nums.sort_unstable();

    let nix_env_bin = resolve_nix_bin_or_default(ctx, "nix-env");
    let nix_gc_bin = resolve_nix_bin_or_default(ctx, "nix-collect-garbage");
    let delete_args = build_delete_args(&hm_profile, &hm_nums);

    let delete_cmd = CommandSpec::new(nix_env_bin.clone(), delete_args, false);
    let gc_cmd = CommandSpec::new(nix_gc_bin, Vec::<String>::new(), false);
    let cmd_summary = format!(
        "{}; {}",
        delete_cmd.display_command(),
        gc_cmd.display_command()
    );

    if session.dry_run() {
        session.log(format!("[dry-run] Would execute: {cmd_summary}"));
        for (_, item) in selected_hm {
            session.record_dry_run(
                item.id.clone(),
                item.title.clone(),
                item.size_bytes,
                true,
                Some(cmd_summary.clone()),
                format!("[dry-run] Would remove {} ({})", item.title, item.id),
            );
        }
        return;
    }

    run_hm_live_cleanup(ctx, selected_hm, (&delete_cmd, &gc_cmd), session);
}

fn run_hm_live_cleanup(
    ctx: &ScanContext,
    selected_hm: &[SelectedGen],
    cmds: (&CommandSpec, &CommandSpec),
    session: &mut ModuleCleanSession,
) {
    let (delete_cmd, gc_cmd) = cmds;
    let cmd_summary = format!(
        "{}; {}",
        delete_cmd.display_command(),
        gc_cmd.display_command()
    );
    let arg_refs: Vec<&str> = delete_cmd.args.iter().map(String::as_str).collect();

    if let Err(err) = ctx.runner.run(&delete_cmd.program, &arg_refs) {
        let msg = append_daemon_hint_if_needed(&err, ctx.platform);
        fail_hm_items(selected_hm, &cmd_summary, &msg, session);
        return;
    }

    session.log(format!("Executed: {}", delete_cmd.display_command()));
    match ctx.runner.run(&gc_cmd.program, &[]) {
        Ok(gc_out) => {
            session.log(format!("Executed: {} (user)", gc_cmd.program));
            if !gc_out.stdout.trim().is_empty() {
                session.log(gc_out.stdout.trim().to_string());
            }
            for (_, item) in selected_hm {
                session.record_cleaned(
                    item.id.clone(),
                    item.title.clone(),
                    item.size_bytes,
                    true,
                    Some(cmd_summary.clone()),
                    format!("Removed {}", item.title),
                );
            }
        }
        Err(err) => {
            let detail = append_daemon_hint_if_needed(&err, ctx.platform);
            let msg = format!(
                "Home Manager generations were deleted, but nix-collect-garbage failed: {detail}"
            );
            fail_hm_items(selected_hm, &cmd_summary, &msg, session);
        }
    }
}

fn fail_hm_items(
    selected_hm: &[SelectedGen],
    cmd_summary: &str,
    msg: &str,
    session: &mut ModuleCleanSession,
) {
    for (_, item) in selected_hm {
        session.record_failed(
            item.id.clone(),
            item.title.clone(),
            true,
            Some(cmd_summary.to_string()),
            msg.to_string(),
        );
    }
}

fn submit_system_generations(
    ctx: &ScanContext,
    selected_sys: Vec<SelectedGen>,
    session: &mut ModuleCleanSession,
) {
    let mut sys_nums: Vec<u64> = selected_sys.iter().map(|(n, _)| *n).collect();
    sys_nums.sort_unstable();

    let cmds = build_system_commands(ctx, &sys_nums);
    let has_switch = cmds
        .iter()
        .any(|c| c.program.ends_with("switch-to-configuration"));
    let task_desc = if has_switch {
        format!(
            "Delete {} system generation(s), run system GC, and refresh boot menu",
            selected_sys.len()
        )
    } else {
        format!(
            "Delete {} system generation(s) and run system GC",
            selected_sys.len()
        )
    };
    let backend = session.privilege_backend();
    let queue_log = format!(
        "Queued privileged system generation cleanup ({} generation(s)) for single {backend} batch",
        selected_sys.len()
    );
    let pending: Vec<PendingAction> = selected_sys
        .into_iter()
        .map(|(_, item)| PendingAction {
            item_id: item.id,
            description: item.title,
            bytes_reclaimed: item.size_bytes,
            bytes_estimated: true,
        })
        .collect();

    session.submit_privileged(
        "generations:system:batch",
        task_desc,
        cmds,
        pending,
        Some(queue_log),
    );
}

fn build_system_commands(ctx: &ScanContext, gen_numbers: &[u64]) -> Vec<CommandSpec> {
    let nix_env_bin = resolve_nix_bin_or_default(ctx, "nix-env");
    let nix_gc_bin = resolve_nix_bin_or_default(ctx, "nix-collect-garbage");
    let profile_path = ctx.paths.system_profiles_dir.join("system");
    let delete_args = build_delete_args(&profile_path, gen_numbers);

    let mut cmds = vec![
        CommandSpec::new(nix_env_bin, delete_args, true),
        CommandSpec::new(nix_gc_bin, Vec::<String>::new(), true),
    ];

    let switch_bin = &ctx.paths.switch_to_configuration_bin;
    if !switch_bin.as_os_str().is_empty()
        && (switch_bin.exists() || ctx.runner.command_exists(&switch_bin.to_string_lossy()))
    {
        cmds.push(CommandSpec::new(
            switch_bin.to_string_lossy().into_owned(),
            ["boot"],
            true,
        ));
    }

    cmds
}

fn build_delete_args(profile_path: &std::path::Path, gen_numbers: &[u64]) -> Vec<String> {
    let mut args = vec![
        "--profile".to_string(),
        profile_path.to_string_lossy().into_owned(),
        "--delete-generations".to_string(),
    ];
    args.extend(gen_numbers.iter().map(u64::to_string));
    args
}

fn resolve_nix_bin_or_default(ctx: &ScanContext, bin_name: &str) -> String {
    resolve_nix_bin(
        ctx.runner.as_ref(),
        &ctx.paths.home_dir,
        &ctx.paths.xdg_state_home,
        bin_name,
    )
    .unwrap_or_else(|| bin_name.to_string())
}
