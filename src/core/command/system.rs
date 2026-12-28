#[cfg(target_os = "macos")]
use super::process::MACOS_UNPRIVILEGED_FALLBACK_PATHS;
use super::process::{
    CaptureOptions, is_executable_file, resolve_pkexec_binary, run_capture,
    run_interactive_sudo_batch,
};
use super::{CommandOutput, CommandRunner, HostPlatform};
use crate::core::cancel::CancelToken;
use crate::core::error::Result;
use crate::core::privilege::{
    EffectiveEscalator, EscalationEnvironment, PrivilegeEscalator, PrivilegedTaskOutcome,
    build_osascript_resilient_script, build_resilient_privileged_batch_script,
    classify_osascript_failure, classify_pkexec_failure, classify_run0_failure,
    classify_sudo_failure, generate_batch_nonce, parse_resilient_privileged_batch_output,
    resolve_effective_escalator,
};
use crate::core::sys::{is_running_as_root, stdin_is_tty};
use crate::core::types::PrivilegedTask;
use std::env;
use std::path::Path;
use std::sync::{Arc, OnceLock};

/// Production [`CommandRunner`] executing real host binaries and privileged batches.
#[derive(Debug, Clone)]
pub struct SystemCommandRunner {
    escalator: PrivilegeEscalator,
    non_interactive: bool,
    cancel: Option<CancelToken>,
    resolved_escalator: Arc<OnceLock<EffectiveEscalator>>,
}

impl Default for SystemCommandRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemCommandRunner {
    /// Creates a [`SystemCommandRunner`] configured for GUI privilege escalation (Polkit `run0`/`pkexec` on Linux, `osascript` on macOS).
    pub fn new() -> Self {
        Self {
            escalator: PrivilegeEscalator::platform_gui(),
            non_interactive: false,
            cancel: None,
            resolved_escalator: Arc::new(OnceLock::new()),
        }
    }

    /// Creates a [`SystemCommandRunner`] configured with a specific escalation policy.
    pub fn with_escalator(escalator: PrivilegeEscalator, non_interactive: bool) -> Self {
        Self {
            escalator,
            non_interactive,
            cancel: None,
            resolved_escalator: Arc::new(OnceLock::new()),
        }
    }

    /// Attaches a [`CancelToken`] so read-only scan subprocesses can be terminated immediately.
    ///
    /// Never attach a cancel token to runners used for mutating or privileged cleanup operations.
    pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn has_graphical_display() -> bool {
        #[cfg(target_os = "macos")]
        {
            true
        }
        #[cfg(not(target_os = "macos"))]
        {
            env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
                || env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        }
    }

    fn has_osascript(&self) -> bool {
        is_executable_file(Path::new("/usr/bin/osascript")) || self.command_exists("osascript")
    }

    /// Resolves and caches the concrete elevation backend for the current host environment.
    pub fn effective_escalator(&self) -> Result<EffectiveEscalator> {
        if let Some(&cached) = self.resolved_escalator.get() {
            return Ok(cached);
        }
        let env = EscalationEnvironment {
            platform: HostPlatform::current(),
            policy: self.escalator,
            is_root: is_running_as_root(),
            has_graphical_session: Self::has_graphical_display(),
            has_run0: self.has_usable_run0(),
            pkexec_status: resolve_pkexec_binary().0,
            has_osascript: self.has_osascript(),
            has_sudo: self.command_exists("sudo"),
        };
        let resolved = resolve_effective_escalator(&env)?;
        let _ = self.resolved_escalator.set(resolved);
        Ok(resolved)
    }

    fn has_usable_run0(&self) -> bool {
        self.command_exists("run0") && Path::new("/run/systemd/system").is_dir()
    }

    fn run_sudo_batch(&self, script: &str) -> Result<CommandOutput> {
        let platform = HostPlatform::current();
        let gui_alt = match platform {
            HostPlatform::Linux => "`--elevator run0` or `--elevator pkexec` in a desktop session",
            HostPlatform::MacOs => "`--elevator osascript` in a desktop session",
        };

        if !self.non_interactive && stdin_is_tty() {
            return run_interactive_sudo_batch(script, gui_alt);
        }

        self.run_capture(
            "sudo",
            &["-n", "--", "sh", "-u", "-c", script],
            CaptureOptions {
                allow_nonzero: false,
                allow_cancel: false,
            },
        )
        .map_err(|err| classify_sudo_failure(err, platform))
    }

    fn run_capture(
        &self,
        program: &str,
        args: &[&str],
        opts: CaptureOptions,
    ) -> Result<CommandOutput> {
        run_capture(program, args, self.cancel.as_ref(), opts)
    }

    fn execute_escalated_batch(
        &self,
        escalator: EffectiveEscalator,
        tasks: &[PrivilegedTask],
        nonce: &str,
    ) -> Result<CommandOutput> {
        let no_cancel = CaptureOptions {
            allow_nonzero: false,
            allow_cancel: false,
        };
        if escalator == EffectiveEscalator::Osascript {
            let applescript = build_osascript_resilient_script(tasks, nonce)?;
            let bin = if is_executable_file(Path::new("/usr/bin/osascript")) {
                "/usr/bin/osascript"
            } else {
                "osascript"
            };
            return self
                .run_capture(bin, &["-e", &applescript], no_cancel)
                .map_err(classify_osascript_failure);
        }

        let script = build_resilient_privileged_batch_script(tasks, nonce);
        match escalator {
            EffectiveEscalator::DirectRoot => {
                self.run_capture("sh", &["-u", "-c", &script], no_cancel)
            }
            EffectiveEscalator::Run0 => self
                .run_capture(
                    "run0",
                    &[
                        "--background=",
                        "--description=BitJanitor cleanup",
                        "--",
                        "sh",
                        "-u",
                        "-c",
                        &script,
                    ],
                    no_cancel,
                )
                .map_err(classify_run0_failure),
            EffectiveEscalator::Pkexec => {
                let pkexec_bin = resolve_pkexec_binary()
                    .1
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "pkexec".to_string());
                self.run_capture(&pkexec_bin, &["sh", "-u", "-c", &script], no_cancel)
                    .map_err(classify_pkexec_failure)
            }
            EffectiveEscalator::Sudo => self.run_sudo_batch(&script),
            EffectiveEscalator::Osascript => unreachable!(),
        }
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(
            program,
            args,
            CaptureOptions {
                allow_nonzero: false,
                allow_cancel: true,
            },
        )
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(
            program,
            args,
            CaptureOptions {
                allow_nonzero: true,
                allow_cancel: true,
            },
        )
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }

        let nonce = generate_batch_nonce();
        let escalator = self.effective_escalator()?;
        let output = self.execute_escalated_batch(escalator, tasks, &nonce)?;

        Ok(parse_resilient_privileged_batch_output(
            &output.stdout,
            tasks.len(),
            &nonce,
        ))
    }

    fn command_exists(&self, program: &str) -> bool {
        if program.contains('/') {
            return is_executable_file(Path::new(program));
        }

        if let Some(path_var) = env::var_os("PATH")
            && env::split_paths(&path_var).any(|dir| is_executable_file(&dir.join(program)))
        {
            return true;
        }

        #[cfg(target_os = "macos")]
        {
            if MACOS_UNPRIVILEGED_FALLBACK_PATHS
                .iter()
                .any(|dir| is_executable_file(&Path::new(dir).join(program)))
            {
                return true;
            }
        }

        false
    }

    fn privilege_backend_label(&self) -> &'static str {
        match self.effective_escalator() {
            Ok(EffectiveEscalator::DirectRoot) => "root",
            Ok(EffectiveEscalator::Run0) => "run0",
            Ok(EffectiveEscalator::Pkexec) => "pkexec",
            Ok(EffectiveEscalator::Osascript) => "osascript",
            Ok(EffectiveEscalator::Sudo) => "sudo",
            Err(_) => match self.escalator {
                PrivilegeEscalator::Polkit => "Polkit",
                PrivilegeEscalator::Run0 => "run0",
                PrivilegeEscalator::Pkexec => "pkexec",
                PrivilegeEscalator::Osascript => "osascript",
                PrivilegeEscalator::Sudo => "sudo",
                PrivilegeEscalator::Auto => match HostPlatform::current() {
                    HostPlatform::Linux => "run0/pkexec/sudo",
                    HostPlatform::MacOs => "sudo/osascript",
                },
            },
        }
    }
}
