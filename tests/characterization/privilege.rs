use bit_janitor::core::command::{
    CommandSpec, EffectiveEscalator, HostPlatform, PkexecStatus, PrivilegeEscalator,
};
use bit_janitor::core::error::CleanerError;
use bit_janitor::core::privilege::{
    EscalationEnvironment, build_osascript_resilient_script,
    build_resilient_privileged_batch_script, classify_osascript_failure, classify_pkexec_failure,
    classify_run0_failure, classify_sudo_failure, escape_applescript_string,
    parse_resilient_privileged_batch_output, resolve_effective_escalator, shell_quote,
};
use bit_janitor::core::types::PrivilegedTask;

#[test]
fn privilege_resolution_matrix_and_classifiers_are_locked() {
    let linux_base = EscalationEnvironment {
        platform: HostPlatform::Linux,
        policy: PrivilegeEscalator::Auto,
        is_root: false,
        has_graphical_session: true,
        has_run0: true,
        pkexec_status: PkexecStatus::Usable,
        has_osascript: false,
        has_sudo: true,
    };

    // Linux Auto graphical: run0 -> pkexec -> sudo
    assert_eq!(
        resolve_effective_escalator(&linux_base).unwrap(),
        EffectiveEscalator::Run0
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_run0: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Pkexec
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_run0: false,
            pkexec_status: PkexecStatus::NotSetuidRoot,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    // Linux Auto headless: sudo -> run0 -> pkexec
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_graphical_session: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_graphical_session: false,
            has_sudo: false,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Run0
    );
    // Already root always DirectRoot under Auto & Sudo
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            is_root: true,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::DirectRoot
    );
    // Polkit policy: run0 -> usable pkexec -> actionable errors
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Polkit,
            ..linux_base
        })
        .unwrap(),
        EffectiveEscalator::Run0
    );
    let not_setuid_err = resolve_effective_escalator(&EscalationEnvironment {
        policy: PrivilegeEscalator::Polkit,
        has_run0: false,
        pkexec_status: PkexecStatus::NotSetuidRoot,
        ..linux_base
    })
    .unwrap_err();
    assert!(matches!(
        not_setuid_err,
        CleanerError::PrivilegeEscalationFailed { ref backend, ref reason, .. }
            if backend == "polkit" && reason.contains("setuid root")
    ));

    // macOS Auto & cross-OS rejections
    let mac_base = EscalationEnvironment {
        platform: HostPlatform::MacOs,
        policy: PrivilegeEscalator::Auto,
        is_root: false,
        has_graphical_session: true,
        has_run0: false,
        pkexec_status: PkexecStatus::Missing,
        has_osascript: true,
        has_sudo: true,
    };
    assert_eq!(
        resolve_effective_escalator(&mac_base).unwrap(),
        EffectiveEscalator::Sudo
    );
    assert_eq!(
        resolve_effective_escalator(&EscalationEnvironment {
            has_sudo: false,
            ..mac_base
        })
        .unwrap(),
        EffectiveEscalator::Osascript
    );
    assert!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Run0,
            ..mac_base
        })
        .is_err()
    );
    assert!(
        resolve_effective_escalator(&EscalationEnvironment {
            policy: PrivilegeEscalator::Osascript,
            ..linux_base
        })
        .is_err()
    );

    // Classifiers
    let pk_setuid = classify_pkexec_failure(CleanerError::CommandFailed {
        program: "/run/current-system/sw/bin/pkexec".to_string(),
        args: vec![],
        status: Some(127),
        stderr: "pkexec must be setuid root".to_string(),
    });
    assert!(matches!(
        pk_setuid,
        CleanerError::PrivilegeEscalationFailed { ref backend, ref reason, .. }
            if backend == "pkexec" && reason == "pkexec must be setuid root"
    ));

    let run0_cancel = classify_run0_failure(CleanerError::CommandFailed {
        program: "run0".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "Authentication cancelled by user".to_string(),
    });
    assert!(matches!(
        run0_cancel,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: None, .. }
            if backend == "run0"
    ));

    let sudo_nopass = classify_sudo_failure(
        CleanerError::CommandFailed {
            program: "sudo".to_string(),
            args: vec![],
            status: Some(1),
            stderr: "sudo: a password is required".to_string(),
        },
        HostPlatform::Linux,
    );
    assert!(matches!(
        sudo_nopass,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: Some(_), .. }
            if backend == "sudo"
    ));

    let osa_cancel = classify_osascript_failure(CleanerError::CommandFailed {
        program: "/usr/bin/osascript".to_string(),
        args: vec![],
        status: Some(1),
        stderr: "execution error: User canceled. (-128)".to_string(),
    });
    assert!(matches!(
        osa_cancel,
        CleanerError::PrivilegeEscalationFailed { ref backend, hint: None, .. }
            if backend == "osascript"
    ));

    // Quoting & resilient batch framing
    assert_eq!(shell_quote(""), "''");
    assert_eq!(shell_quote("/nix/store"), "/nix/store");
    assert_eq!(shell_quote("a'b c"), "'a'\\''b c'");
    assert!(escape_applescript_string("bad\0nul").is_err());
    assert!(escape_applescript_string("bad\x07bell").is_err());
    assert_eq!(
        escape_applescript_string("a\"b\\c\n\t").unwrap(),
        "a\\\"b\\\\c\\n\\t"
    );

    let tasks = vec![
        PrivilegedTask {
            module_id: "m1".into(),
            item_ids: vec!["m1:a".into()],
            description: "task 1".into(),
            estimated_bytes: 10,
            commands: vec![CommandSpec::new("echo", ["hello"], true)],
        },
        PrivilegedTask {
            module_id: "m2".into(),
            item_ids: vec!["m2:b".into()],
            description: "task 2".into(),
            estimated_bytes: 20,
            commands: vec![CommandSpec::new("false", Vec::<String>::new(), true)],
        },
    ];
    let script = build_resilient_privileged_batch_script(&tasks, "n42");
    assert!(script.contains("set -u"));
    assert!(script.contains("__BJ_n42_0_START__"));
    assert!(script.contains("__BJ_n42_1_END__"));
    let osa = build_osascript_resilient_script(&tasks, "n42").expect("osascript");
    assert!(osa.contains("with administrator privileges without altering line endings"));

    let fake_stdout = "__BJ_n42_0_START__\nhello\n\n__BJ_n42_0_END__:0\n__BJ_n42_1_START__\nboom\n\n__BJ_n42_1_END__:2\n";
    let outcomes = parse_resilient_privileged_batch_output(fake_stdout, 3, "n42");
    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0].exit_code, 0);
    assert_eq!(outcomes[0].output, "hello");
    assert_eq!(outcomes[1].exit_code, 2);
    assert_eq!(outcomes[1].output, "boom");
    assert_eq!(outcomes[2].exit_code, -1);
}
