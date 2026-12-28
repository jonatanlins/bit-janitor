use super::*;
use crate::core::command::{CommandRunner, CommandSpec, SystemCommandRunner};
use crate::core::types::PrivilegedTask;

#[test]
fn shell_quoting_and_batch_script_escape_special_chars() {
    assert_eq!(
        shell_quote("/nix/var/nix/profiles"),
        "/nix/var/nix/profiles"
    );
    assert_eq!(shell_quote("hello world"), "'hello world'");
    assert_eq!(shell_quote("it's"), "'it'\\''s'");
    assert_eq!(shell_quote(""), "''");

    let tasks = vec![PrivilegedTask {
        module_id: "generations".to_string(),
        item_ids: vec!["generations:system:180".to_string()],
        description: "Delete generation".to_string(),
        estimated_bytes: 0,
        commands: vec![
            CommandSpec::new(
                "nix-env",
                [
                    "--profile",
                    "/nix/var/nix/profiles/system",
                    "--delete-generations",
                    "180",
                ],
                true,
            ),
            CommandSpec::new("journalctl", ["--vacuum-size=200M"], true),
        ],
    }];

    let script = build_resilient_privileged_batch_script(&tasks, "n1");
    assert!(script.starts_with("set -u\nexport LC_ALL=C\n"));
    assert!(
        script.contains("nix-env --profile /nix/var/nix/profiles/system --delete-generations 180")
    );
    assert!(script.contains("journalctl --vacuum-size=200M"));
}

#[test]
fn resolves_effective_privilege_escalator_for_all_host_environments() {
    let env = |platform,
               policy,
               is_root,
               has_graphical_session,
               has_run0,
               pkexec_status,
               has_osascript,
               has_sudo| EscalationEnvironment {
        platform,
        policy,
        is_root,
        has_graphical_session,
        has_run0,
        pkexec_status,
        has_osascript,
        has_sudo,
    };

    // Linux: Polkit policy (GUI default) prefers run0, falls back to setuid pkexec
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Polkit,
            false,
            true,
            true,
            PkexecStatus::NotSetuidRoot,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Run0
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Polkit,
            false,
            true,
            false,
            PkexecStatus::Usable,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    let polkit_not_setuid = resolve_effective_escalator(&env(
        HostPlatform::Linux,
        PrivilegeEscalator::Polkit,
        false,
        true,
        false,
        PkexecStatus::NotSetuidRoot,
        false,
        true,
    ))
    .unwrap_err();
    assert!(matches!(
        polkit_not_setuid,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: Some(ref h),
        } if backend == "polkit"
            && reason.contains("setuid root")
            && h.contains("enablePkexecWrapper")
            && h.contains("--elevator sudo")
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Polkit,
            false,
            true,
            false,
            PkexecStatus::Missing,
            false,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "polkit"
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Polkit,
            false,
            true,
            false,
            PkexecStatus::Missing,
            true,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "polkit"
    ));

    // Linux: strict run0
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Run0,
            false,
            true,
            true,
            PkexecStatus::Missing,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Run0
    );
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Run0,
            false,
            true,
            false,
            PkexecStatus::Usable,
            false,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "run0"
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Run0,
            false,
            true,
            true,
            PkexecStatus::Missing,
            true,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "run0"
    ));

    // Linux: strict pkexec
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Pkexec,
            false,
            true,
            false,
            PkexecStatus::Usable,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    let non_setuid_pkexec = resolve_effective_escalator(&env(
        HostPlatform::Linux,
        PrivilegeEscalator::Pkexec,
        false,
        true,
        true,
        PkexecStatus::NotSetuidRoot,
        false,
        true,
    ))
    .unwrap_err();
    assert!(matches!(
        non_setuid_pkexec,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: Some(ref h),
        } if backend == "pkexec"
            && reason.contains("setuid root")
            && h.contains("enablePkexecWrapper")
            && h.contains("--elevator run0")
    ));
    let missing_pkexec = resolve_effective_escalator(&env(
        HostPlatform::Linux,
        PrivilegeEscalator::Pkexec,
        false,
        true,
        false,
        PkexecStatus::Missing,
        false,
        true,
    ))
    .unwrap_err();
    assert!(matches!(
        missing_pkexec,
        CleanerError::PrivilegeEscalationFailed { ref backend, .. } if backend == "pkexec"
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Osascript,
            false,
            true,
            true,
            PkexecStatus::Usable,
            false,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
    ));

    // Linux: explicit sudo
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Sudo,
            false,
            true,
            true,
            PkexecStatus::Usable,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Sudo,
            true,
            false,
            false,
            PkexecStatus::Missing,
            false,
            false
        ))
        .unwrap(),
        EffectiveEscalator::DirectRoot
    );
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Sudo,
            false,
            true,
            true,
            PkexecStatus::Usable,
            false,
            false
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "sudo"
    ));

    // Linux: Auto mode
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            true,
            false,
            false,
            PkexecStatus::Missing,
            false,
            false
        ))
        .unwrap(),
        EffectiveEscalator::DirectRoot
    );
    // Graphical NixOS 27.05: run0 available, pkexec non-setuid -> run0
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            true,
            true,
            PkexecStatus::NotSetuidRoot,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Run0
    );
    // Graphical with usable pkexec and no run0 -> pkexec
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::Usable,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    // Graphical with no run0 and non-setuid pkexec -> sudo
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::NotSetuidRoot,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    // Graphical with no run0, missing pkexec -> sudo
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::Missing,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    // Headless prefers sudo, then run0, then usable pkexec
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            false,
            true,
            PkexecStatus::Usable,
            false,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            false,
            true,
            PkexecStatus::Usable,
            false,
            false
        ))
        .unwrap(),
        EffectiveEscalator::Run0
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            false,
            false,
            PkexecStatus::Usable,
            false,
            false
        ))
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    let auto_not_setuid = resolve_effective_escalator(&env(
        HostPlatform::Linux,
        PrivilegeEscalator::Auto,
        false,
        true,
        false,
        PkexecStatus::NotSetuidRoot,
        false,
        false,
    ))
    .unwrap_err();
    assert!(matches!(
        auto_not_setuid,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            ..
        } if backend == "auto" && reason.contains("setuid root")
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::Linux,
            PrivilegeEscalator::Auto,
            false,
            false,
            false,
            PkexecStatus::Missing,
            false,
            false
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
    ));

    // macOS: strict osascript (GUI default), auto prefers sudo, pkexec rejected
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Osascript,
            false,
            true,
            false,
            PkexecStatus::Missing,
            true,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Osascript
    );
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Osascript,
            false,
            true,
            false,
            PkexecStatus::Missing,
            false,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "osascript"
    ));
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Pkexec,
            false,
            true,
            false,
            PkexecStatus::Usable,
            true,
            true
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "pkexec"
    ));
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Auto,
            true,
            true,
            false,
            PkexecStatus::Missing,
            true,
            true
        ))
        .unwrap(),
        EffectiveEscalator::DirectRoot
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::Missing,
            true,
            true
        ))
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::Missing,
            true,
            false
        ))
        .unwrap(),
        EffectiveEscalator::Osascript
    );
    assert!(matches!(
        resolve_effective_escalator(&env(
            HostPlatform::MacOs,
            PrivilegeEscalator::Auto,
            false,
            true,
            false,
            PkexecStatus::Missing,
            false,
            false
        )),
        Err(CleanerError::PrivilegeEscalationFailed { ref backend, .. }) if backend == "auto"
    ));
}

#[test]
fn escapes_applescript_strings_and_builds_safe_osascript_batch() {
    let escaped = escape_applescript_string("a\"b\\c\nd\te\rf$(whoami)`id` 'quoted' ü").unwrap();
    assert_eq!(escaped, "a\\\"b\\\\c\\nd\\te\\rf$(whoami)`id` 'quoted' ü");

    assert!(matches!(
        escape_applescript_string("bad\0nul"),
        Err(CleanerError::InvalidConfig(_))
    ));
    assert!(matches!(
        escape_applescript_string("bad\x07bell"),
        Err(CleanerError::InvalidConfig(_))
    ));

    let tasks = vec![PrivilegedTask {
        module_id: "generations".to_string(),
        item_ids: vec!["generations:system:12".to_string()],
        description: "Delete generation".to_string(),
        estimated_bytes: 0,
        commands: vec![CommandSpec::new(
            "/run/current-system/sw/bin/nix-env",
            [
                "--profile",
                "/nix/var/nix/profiles/system",
                "--delete-generations",
                "12",
                "path with \"quotes\" and 'single' and $(echo nope) and \\slash",
            ],
            true,
        )],
    }];

    let batch = build_resilient_privileged_batch_script(&tasks, "osa_1");
    assert!(batch.contains("/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin"));
    assert!(!batch.contains("/opt/homebrew"));

    let script = build_osascript_resilient_script(&tasks, "osa_1").unwrap();
    assert!(script.starts_with("do shell script \"/bin/sh -u -c 'set -u\\n"));
    assert!(script.ends_with("with administrator privileges without altering line endings"));
    assert!(script.contains("\\\"quotes\\\""));
    assert!(script.contains("\\\\slash"));
}

#[test]
fn classifies_osascript_failures_with_actionable_diagnostics() {
    let not_found = classify_osascript_failure(CleanerError::CommandNotFound {
        program: "/usr/bin/osascript".to_string(),
    });
    assert!(matches!(
        not_found,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "osascript" && h.contains("--elevator sudo")
    ));

    let canceled = classify_osascript_failure(CleanerError::CommandFailed {
        program: "/usr/bin/osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "execution error: User canceled. (-128)".to_string(),
    });
    assert!(matches!(
        canceled,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: None,
        } if backend == "osascript" && reason.contains("cancelled")
    ));

    let no_gui = classify_osascript_failure(CleanerError::CommandFailed {
        program: "/usr/bin/osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "execution error: No user interaction allowed. (-1713)".to_string(),
    });
    assert!(matches!(
        no_gui,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "osascript" && h.contains("--elevator sudo")
    ));

    let inner_failure = classify_osascript_failure(CleanerError::CommandFailed {
        program: "/usr/bin/osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "nix-collect-garbage: unexpected store error (1)".to_string(),
    });
    assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
}

#[cfg(target_os = "macos")]
#[test]
fn live_osascript_round_trips_escaped_shell_arguments_without_privileges() {
    let payload = "hello \"world\" 'single' \\back $(safe) `safe`";
    let shell_cmd = format!("printf '%s' {}", shell_quote(payload));
    let escaped = escape_applescript_string(&shell_cmd).unwrap();
    let script = format!("do shell script \"{escaped}\" without altering line endings");
    let runner = SystemCommandRunner::new();
    let out = runner
        .run("/usr/bin/osascript", &["-e", &script])
        .expect("osascript unprivileged round-trip");
    assert_eq!(out.stdout.trim_end_matches('\n'), payload);
}

#[test]
fn classifies_pkexec_failures_with_actionable_diagnostics() {
    let not_found = classify_pkexec_failure(CleanerError::CommandNotFound {
        program: "pkexec".to_string(),
    });
    assert!(matches!(
        not_found,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "pkexec" && h.contains("--elevator sudo")
    ));

    let not_setuid = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "/run/current-system/sw/bin/pkexec".to_string(),
        args: vec![],
        status: Some(127),
        stderr: "pkexec must be setuid root".to_string(),
    });
    assert!(matches!(
        not_setuid,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: Some(ref h),
        } if backend == "pkexec"
            && reason.contains("setuid root")
            && !reason.contains("authentication agent")
            && h.contains("enablePkexecWrapper")
            && h.contains("--elevator run0")
    ));

    let dismissed = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "pkexec".to_string(),
        args: vec![],
        status: Some(126),
        stderr: "Request dismissed".to_string(),
    });
    assert!(matches!(
        dismissed,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: None,
        } if backend == "pkexec" && reason.contains("cancelled")
    ));

    let no_agent = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "pkexec".to_string(),
        args: vec![],
        status: Some(127),
        stderr: "Error executing command as another user: No authentication agent found"
            .to_string(),
    });
    assert!(matches!(
        no_agent,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "pkexec" && h.contains("Polkit agent") && h.contains("--elevator sudo")
    ));

    let inner_failure = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "pkexec".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "nix-collect-garbage: unexpected failure".to_string(),
    });
    assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
}

#[test]
fn classifies_run0_failures_with_actionable_diagnostics() {
    let not_found = classify_run0_failure(CleanerError::CommandNotFound {
        program: "run0".to_string(),
    });
    assert!(matches!(
        not_found,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "run0" && h.contains("--elevator pkexec") && h.contains("--elevator sudo")
    ));

    let dismissed = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "Failed to start transient service unit: Authentication dismissed".to_string(),
    });
    assert!(matches!(
        dismissed,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: None,
        } if backend == "run0" && reason.contains("cancelled")
    ));

    let access_denied = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "Failed to start transient service unit: Access denied as the requested operation requires interactive authentication."
            .to_string(),
    });
    assert!(matches!(
        access_denied,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: Some(ref h),
        } if backend == "run0"
            && reason.contains("Access denied")
            && h.contains("Polkit")
            && h.contains("--elevator sudo")
    ));

    let interactive_req = classify_run0_failure(CleanerError::CommandFailed {
        program: "/run/current-system/sw/bin/run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "Interactive authentication required.".to_string(),
    });
    assert!(matches!(
        interactive_req,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            ref reason,
            hint: Some(ref h),
        } if backend == "run0"
            && reason.contains("Interactive authentication required")
            && h.contains("--elevator sudo")
    ));

    let inner_failure = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "nix-collect-garbage: unexpected failure".to_string(),
    });
    assert!(matches!(inner_failure, CleanerError::CommandFailed { .. }));
}

#[test]
fn resilient_batch_script_and_parser_isolate_task_failures_and_fail_loudly_on_missing_markers() {
    let tasks = vec![
        PrivilegedTask {
            module_id: "mod_a".to_string(),
            item_ids: vec!["a".to_string()],
            description: "task a".to_string(),
            estimated_bytes: 100,
            commands: vec![
                CommandSpec::new("/bin/sh", ["-c", "echo step1"], true),
                CommandSpec::new("/bin/sh", ["-c", "echo step2"], true),
            ],
        },
        PrivilegedTask {
            module_id: "mod_b".to_string(),
            item_ids: vec!["b".to_string()],
            description: "task b".to_string(),
            estimated_bytes: 200,
            commands: vec![
                CommandSpec::new("/bin/sh", ["-c", "echo failing >&2; exit 42"], true),
                CommandSpec::new("/bin/sh", ["-c", "echo should_not_run"], true),
            ],
        },
        PrivilegedTask {
            module_id: "mod_c".to_string(),
            item_ids: vec!["c".to_string()],
            description: "task c".to_string(),
            estimated_bytes: 300,
            commands: vec![CommandSpec::new("/bin/sh", ["-c", "printf 'no_nl'"], true)],
        },
    ];

    let nonce = "test_nonce_1";
    let script = build_resilient_privileged_batch_script(&tasks, nonce);
    assert!(script.starts_with("set -u\nexport LC_ALL=C\n"));
    assert!(!script.contains("set -eu"));

    let runner = SystemCommandRunner::new();
    let out = runner
        .run("/bin/sh", &["-u", "-c", &script])
        .expect("resilient batch should exit 0 after isolating task failures");
    let outcomes = parse_resilient_privileged_batch_output(&out.stdout, tasks.len(), nonce);
    assert_eq!(outcomes.len(), 3);

    assert!(outcomes[0].success());
    assert_eq!(outcomes[0].exit_code, 0);
    assert_eq!(outcomes[0].output, "step1\nstep2");

    assert!(!outcomes[1].success());
    assert_eq!(outcomes[1].exit_code, 42);
    assert_eq!(outcomes[1].output, "failing");
    assert!(!outcomes[1].output.contains("should_not_run"));

    assert!(outcomes[2].success());
    assert_eq!(outcomes[2].exit_code, 0);
    assert_eq!(outcomes[2].output, "no_nl");

    let truncated = "__BJ_test_nonce_1_0_START__\npartial\n";
    let missing_outcomes = parse_resilient_privileged_batch_output(truncated, 2, nonce);
    assert_eq!(missing_outcomes[0].exit_code, -1);
    assert!(missing_outcomes[0].output.contains("missing status marker"));
    assert_eq!(missing_outcomes[1].exit_code, -1);
}

#[test]
fn subshell_isolation_prevents_shell_builtin_exit_from_aborting_subsequent_tasks() {
    let tasks = vec![
        PrivilegedTask {
            module_id: "mod_a".to_string(),
            item_ids: vec!["a".to_string()],
            description: "task calling exit builtin".to_string(),
            estimated_bytes: 0,
            commands: vec![CommandSpec::new("exit", ["9"], true)],
        },
        PrivilegedTask {
            module_id: "mod_b".to_string(),
            item_ids: vec!["b".to_string()],
            description: "subsequent task".to_string(),
            estimated_bytes: 0,
            commands: vec![CommandSpec::new("/bin/sh", ["-c", "echo survived"], true)],
        },
    ];

    let nonce = "test_subshell_1";
    let script = build_resilient_privileged_batch_script(&tasks, nonce);
    let runner = SystemCommandRunner::new();
    let out = runner
        .run("/bin/sh", &["-u", "-c", &script])
        .expect("batch wrapper should still exit 0");
    let outcomes = parse_resilient_privileged_batch_output(&out.stdout, tasks.len(), nonce);
    assert_eq!(outcomes[0].exit_code, 9);
    assert_eq!(outcomes[1].exit_code, 0);
    assert_eq!(outcomes[1].output, "survived");
}

#[test]
fn classifies_sudo_failures_with_actionable_diagnostics() {
    let no_tty = classify_sudo_failure(
        CleanerError::CommandFailed {
            program: "sudo".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "sudo: a password is required".to_string(),
        },
        HostPlatform::Linux,
    );
    assert!(matches!(
        no_tty,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "sudo" && h.contains("--elevator run0")
    ));

    let not_sudoer = classify_sudo_failure(
        CleanerError::CommandFailed {
            program: "sudo".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "alice is not in the sudoers file.".to_string(),
        },
        HostPlatform::MacOs,
    );
    assert!(matches!(
        not_sudoer,
        CleanerError::PrivilegeEscalationFailed {
            ref backend,
            hint: Some(ref h),
            ..
        } if backend == "sudo" && h.contains("--elevator osascript")
    ));
}

#[test]
fn classify_does_not_mislabel_unrelated_exit_127_or_polkit_mentions() {
    let unrelated_127 = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "pkexec".to_string(),
        args: vec![],
        status: Some(127),
        stderr: "sh: 1: missing-cmd: not found".to_string(),
    });
    assert!(matches!(unrelated_127, CleanerError::CommandFailed { .. }));

    let unrelated_polkit_word = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "package polkit-qt failed to remove".to_string(),
    });
    assert!(matches!(
        unrelated_polkit_word,
        CleanerError::CommandFailed { .. }
    ));

    let unrelated_auth_word = classify_osascript_failure(CleanerError::CommandFailed {
        program: "osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "curl: failed to send authorization header".to_string(),
    });
    assert!(matches!(
        unrelated_auth_word,
        CleanerError::CommandFailed { .. }
    ));
}
