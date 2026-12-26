use crate::core::cancel::CancelToken;
use crate::core::error::{CleanerError, Result};
pub use crate::core::privilege::{
    EffectiveEscalator, PkexecStatus, PrivilegeEscalator, PrivilegedTaskOutcome,
};
use crate::core::privilege::{
    EscalationEnvironment, build_osascript_resilient_script,
    build_resilient_privileged_batch_script, classify_osascript_failure, classify_pkexec_failure,
    classify_run0_failure, classify_sudo_failure, generate_batch_nonce,
    parse_resilient_privileged_batch_output, resolve_effective_escalator, shell_quote,
};
use crate::core::sys::{is_running_as_root, stdin_is_tty};
use crate::core::types::PrivilegedTask;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Specification of an external command invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub privileged: bool,
}

impl CommandSpec {
    /// Creates a new [`CommandSpec`].
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
        privileged: bool,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            privileged,
        }
    }

    /// Formats the command in human-readable form for logs and dry-run reports.
    pub fn display_command(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program));
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

/// Captured output of a command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Creates a successful [`CommandOutput`] with exit code `0`.
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Returns `true` when the command exited with code `0`.
    pub fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Host operating system category used to select platform conventions across core, CLI, and GUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPlatform {
    Linux,
    MacOs,
}

impl HostPlatform {
    /// Returns the compile-time target [`HostPlatform`].
    pub const fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::Linux
        }
    }
}

/// Abstraction over external process execution so core modules are 100% testable.
pub trait CommandRunner: Send + Sync {
    /// Runs an unprivileged command and returns its output, failing on non-zero exit status.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput>;

    /// Runs an unprivileged command and returns its [`CommandOutput`] even on non-zero exit status.
    ///
    /// Only spawn / missing-binary / I/O errors return `Err`.
    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        match self.run(program, args) {
            Ok(out) => Ok(out),
            Err(CleanerError::CommandFailed { status, stderr, .. }) => Ok(CommandOutput {
                status_code: status.unwrap_or(1),
                stdout: String::new(),
                stderr,
            }),
            Err(err) => Err(err),
        }
    }

    /// Executes privileged [`PrivilegedTask`]s in one elevation prompt, isolating failures per task.
    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>>;

    /// Returns `true` if `program` is available in `PATH` or as an executable path.
    fn command_exists(&self, program: &str) -> bool;

    /// Human-readable name of the privilege escalation backend used by this runner.
    fn privilege_backend_label(&self) -> &'static str {
        if cfg!(target_os = "macos") {
            "osascript"
        } else {
            "pkexec"
        }
    }
}

#[cfg(target_os = "macos")]
const MACOS_UNPRIVILEGED_FALLBACK_PATHS: &[&str] = &[
    "/run/current-system/sw/bin",
    "/nix/var/nix/profiles/default/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/opt/podman/bin",
    "/Applications/Docker.app/Contents/Resources/bin",
];

/// Production [`CommandRunner`] executing real host binaries and privileged batches.
#[derive(Debug, Clone)]
pub struct SystemCommandRunner {
    escalator: PrivilegeEscalator,
    non_interactive: bool,
    cancel: Option<CancelToken>,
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
        }
    }

    /// Creates a [`SystemCommandRunner`] configured with a specific escalation policy.
    pub fn with_escalator(escalator: PrivilegeEscalator, non_interactive: bool) -> Self {
        Self {
            escalator,
            non_interactive,
            cancel: None,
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
        Self::is_executable_file(Path::new("/usr/bin/osascript"))
            || self.command_exists("osascript")
    }

    #[cfg(target_os = "macos")]
    fn augmented_macos_path() -> std::ffi::OsString {
        let mut dirs: Vec<PathBuf> = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        for extra in MACOS_UNPRIVILEGED_FALLBACK_PATHS {
            let p = PathBuf::from(extra);
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        env::join_paths(dirs)
            .unwrap_or_else(|_| std::ffi::OsString::from("/usr/bin:/bin:/usr/sbin:/sbin"))
    }

    /// Resolves the concrete elevation backend for the current host environment.
    pub fn effective_escalator(&self) -> Result<EffectiveEscalator> {
        let env = EscalationEnvironment {
            platform: HostPlatform::current(),
            policy: self.escalator,
            is_root: is_running_as_root(),
            has_graphical_session: Self::has_graphical_display(),
            has_run0: self.has_usable_run0(),
            pkexec_status: Self::resolve_pkexec_binary().0,
            has_osascript: self.has_osascript(),
            has_sudo: self.command_exists("sudo"),
        };
        resolve_effective_escalator(&env)
    }

    fn can_execute(path: &Path) -> bool {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is a valid NUL-terminated C string and `access(X_OK)` is read-only.
        unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
    }

    fn is_executable_file(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| {
                m.is_file() && (m.permissions().mode() & 0o111 != 0) && Self::can_execute(path)
            })
            .unwrap_or(false)
    }

    fn is_setuid_root_executable(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| {
                m.is_file()
                    && (m.permissions().mode() & 0o111 != 0)
                    && m.uid() == 0
                    && (m.permissions().mode() & 0o4000 != 0)
                    && Self::can_execute(path)
            })
            .unwrap_or(false)
    }

    fn resolve_pkexec_in_dirs<I: IntoIterator<Item = PathBuf>>(
        dirs: I,
        is_root: bool,
    ) -> (PkexecStatus, Option<PathBuf>) {
        let mut first_exec: Option<PathBuf> = None;
        for dir in dirs {
            let candidate = dir.join("pkexec");
            if Self::is_setuid_root_executable(&candidate) {
                return (PkexecStatus::Usable, Some(candidate));
            }
            if first_exec.is_none() && Self::is_executable_file(&candidate) {
                first_exec = Some(candidate);
            }
        }
        if first_exec.is_some() {
            if is_root {
                (PkexecStatus::Usable, first_exec)
            } else {
                (PkexecStatus::NotSetuidRoot, None)
            }
        } else {
            (PkexecStatus::Missing, None)
        }
    }

    fn resolve_pkexec_binary() -> (PkexecStatus, Option<PathBuf>) {
        let dirs: Vec<PathBuf> = env::var_os("PATH")
            .map(|p| env::split_paths(&p).collect())
            .unwrap_or_default();
        Self::resolve_pkexec_in_dirs(dirs, is_running_as_root())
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
            let child = Command::new("sudo")
                .args(["--", "sh", "-u", "-c", script])
                .env("LC_ALL", "C")
                .stdin(Stdio::inherit())
                .stderr(Stdio::inherit())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        CleanerError::PrivilegeEscalationFailed {
                            backend: "sudo".to_string(),
                            reason: "sudo is not installed".to_string(),
                            hint: Some(format!("Install `sudo` or run with {gui_alt}.")),
                        }
                    } else {
                        CleanerError::io("sudo", e)
                    }
                })?;

            let output = child
                .wait_with_output()
                .map_err(|e| CleanerError::io("sudo", e))?;
            let status_code = output.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();

            if !output.status.success() {
                return Err(CleanerError::PrivilegeEscalationFailed {
                    backend: "sudo".to_string(),
                    reason: format!(
                        "sudo authentication cancelled or failed (exit {status_code}; see terminal output)"
                    ),
                    hint: Some(format!(
                        "Verify your password/sudoers permissions or run with {gui_alt}."
                    )),
                });
            }

            return Ok(CommandOutput {
                status_code,
                stdout,
                stderr: String::new(),
            });
        }

        self.run_capture(
            "sudo",
            &["-n", "--", "sh", "-u", "-c", script],
            false,
            false,
        )
        .map_err(|err| classify_sudo_failure(err, platform))
    }

    fn run_capture(
        &self,
        program: &str,
        args: &[&str],
        allow_nonzero: bool,
        allow_cancel: bool,
    ) -> Result<CommandOutput> {
        let mut cmd = Command::new(program);
        cmd.args(args).env("LC_ALL", "C").stdin(Stdio::null());
        #[cfg(target_os = "macos")]
        {
            cmd.env("PATH", Self::augmented_macos_path());
        }

        let cancel_token = if allow_cancel {
            self.cancel.as_ref()
        } else {
            None
        };

        let (status_code, status_opt, stdout, stderr) = if let Some(token) = cancel_token {
            token.check()?;
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            #[cfg(unix)]
            cmd.process_group(0);

            let mut child = cmd.spawn().map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    CleanerError::CommandNotFound {
                        program: program.to_string(),
                    }
                } else {
                    CleanerError::io(program, e)
                }
            })?;

            let pid = child.id();
            if !token.register_pgid(pid) {
                CancelToken::kill_process_group(pid);
                let _ = child.wait();
                return Err(CleanerError::Cancelled);
            }

            let stdout_pipe = child.stdout.take();
            let stderr_pipe = child.stderr.take();
            let (stdout_buf, stderr_buf) = std::thread::scope(|scope| {
                let out_handle = scope.spawn(|| {
                    let mut buf = Vec::new();
                    if let Some(mut pipe) = stdout_pipe {
                        let _ = pipe.read_to_end(&mut buf);
                    }
                    buf
                });
                let err_handle = scope.spawn(|| {
                    let mut buf = Vec::new();
                    if let Some(mut pipe) = stderr_pipe {
                        let _ = pipe.read_to_end(&mut buf);
                    }
                    buf
                });
                (
                    out_handle.join().unwrap_or_default(),
                    err_handle.join().unwrap_or_default(),
                )
            });

            let status = loop {
                if let Some(status) = token.try_wait_and_unregister(&mut child, program)? {
                    break status;
                }
                std::thread::sleep(Duration::from_millis(10));
            };

            token.check()?;

            (
                status.code().unwrap_or(-1),
                status.code(),
                String::from_utf8_lossy(&stdout_buf).into_owned(),
                String::from_utf8_lossy(&stderr_buf).into_owned(),
            )
        } else {
            let output = cmd.output().map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    CleanerError::CommandNotFound {
                        program: program.to_string(),
                    }
                } else {
                    CleanerError::io(program, e)
                }
            })?;
            (
                output.status.code().unwrap_or(-1),
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };

        if !allow_nonzero && status_code != 0 {
            return Err(CleanerError::CommandFailed {
                program: program.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                status: status_opt,
                stderr: if stderr.trim().is_empty() {
                    stdout.trim().to_string()
                } else {
                    stderr.trim().to_string()
                },
            });
        }

        Ok(CommandOutput {
            status_code,
            stdout,
            stderr,
        })
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(program, args, false, true)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_capture(program, args, true, true)
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }

        let nonce = generate_batch_nonce();
        let output = match self.effective_escalator()? {
            EffectiveEscalator::DirectRoot => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run_capture("sh", &["-u", "-c", &script], false, false)?
            }
            EffectiveEscalator::Run0 => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run_capture(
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
                    false,
                    false,
                )
                .map_err(classify_run0_failure)?
            }
            EffectiveEscalator::Pkexec => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                let pkexec_bin = Self::resolve_pkexec_binary()
                    .1
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "pkexec".to_string());
                self.run_capture(&pkexec_bin, &["sh", "-u", "-c", &script], false, false)
                    .map_err(classify_pkexec_failure)?
            }
            EffectiveEscalator::Osascript => {
                let applescript = build_osascript_resilient_script(tasks, &nonce)?;
                let osascript_bin = if Self::is_executable_file(Path::new("/usr/bin/osascript")) {
                    "/usr/bin/osascript"
                } else {
                    "osascript"
                };
                self.run_capture(osascript_bin, &["-e", &applescript], false, false)
                    .map_err(classify_osascript_failure)?
            }
            EffectiveEscalator::Sudo => {
                let script = build_resilient_privileged_batch_script(tasks, &nonce);
                self.run_sudo_batch(&script)?
            }
        };

        Ok(parse_resilient_privileged_batch_output(
            &output.stdout,
            tasks.len(),
            &nonce,
        ))
    }

    fn command_exists(&self, program: &str) -> bool {
        if program.contains('/') {
            return Self::is_executable_file(Path::new(program));
        }

        if let Some(path_var) = env::var_os("PATH")
            && env::split_paths(&path_var).any(|dir| Self::is_executable_file(&dir.join(program)))
        {
            return true;
        }

        #[cfg(target_os = "macos")]
        {
            if MACOS_UNPRIVILEGED_FALLBACK_PATHS
                .iter()
                .any(|dir| Self::is_executable_file(&Path::new(dir).join(program)))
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

type TasksBatchHandler =
    Arc<dyn Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync>;
type ExactResponseMap =
    Arc<Mutex<HashMap<(String, Vec<String>), std::result::Result<CommandOutput, String>>>>;
type ProgramResponseMap = Arc<Mutex<HashMap<String, std::result::Result<CommandOutput, String>>>>;
type RecordedCommandList = Arc<Mutex<Vec<(String, Vec<String>)>>>;

/// In-memory mock [`CommandRunner`] for deterministic unit and integration testing.
#[derive(Clone, Default)]
pub struct MockCommandRunner {
    available: Arc<Mutex<HashSet<String>>>,
    exact_responses: ExactResponseMap,
    program_responses: ProgramResponseMap,
    recorded_commands: RecordedCommandList,
    recorded_privileged_batches: Arc<Mutex<Vec<Vec<CommandSpec>>>>,
    privileged_tasks_handler: Arc<Mutex<Option<TasksBatchHandler>>>,
}

impl MockCommandRunner {
    /// Creates an empty [`MockCommandRunner`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `program` as available via [`CommandRunner::command_exists`].
    pub fn with_available(self, program: impl Into<String>) -> Self {
        self.available
            .lock()
            .expect("lock available")
            .insert(program.into());
        self
    }

    /// Marks multiple programs as available.
    pub fn with_available_all<I, S>(self, programs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        {
            let mut set = self.available.lock().expect("lock available");
            for prog in programs {
                set.insert(prog.into());
            }
        }
        self
    }

    /// Registers an exact `(program, args)` response (and marks `program` as available).
    pub fn on_command(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: std::result::Result<CommandOutput, String>,
    ) -> Self {
        let prog = program.into();
        self.available
            .lock()
            .expect("lock available")
            .insert(prog.clone());
        self.exact_responses.lock().expect("lock exact").insert(
            (prog, args.iter().map(|s| (*s).to_string()).collect()),
            output,
        );
        self
    }

    /// Registers an exact `(program, args)` [`CommandOutput`] (including non-zero exit codes).
    pub fn on_command_status(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: CommandOutput,
    ) -> Self {
        self.on_command(program, args, Ok(output))
    }

    /// Registers a fallback response for any invocation of `program`.
    pub fn on_program(
        self,
        program: impl Into<String>,
        output: std::result::Result<CommandOutput, String>,
    ) -> Self {
        let prog = program.into();
        self.available
            .lock()
            .expect("lock available")
            .insert(prog.clone());
        self.program_responses
            .lock()
            .expect("lock program")
            .insert(prog, output);
        self
    }

    /// Sets a custom handler for [`CommandRunner::run_privileged_tasks`].
    pub fn on_privileged_tasks<F>(self, handler: F) -> Self
    where
        F: Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync + 'static,
    {
        *self
            .privileged_tasks_handler
            .lock()
            .expect("lock tasks handler") = Some(Arc::new(handler));
        self
    }

    /// Returns all unprivileged commands executed so far.
    pub fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.recorded_commands
            .lock()
            .expect("lock recorded")
            .clone()
    }

    /// Returns all privileged command batches executed so far.
    pub fn recorded_privileged_batches(&self) -> Vec<Vec<CommandSpec>> {
        self.recorded_privileged_batches
            .lock()
            .expect("lock batches")
            .clone()
    }

    fn run_internal(
        &self,
        program: &str,
        args: &[&str],
        allow_nonzero: bool,
    ) -> Result<CommandOutput> {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.recorded_commands
            .lock()
            .expect("lock recorded")
            .push((program.to_string(), owned_args.clone()));

        let resolve_result = |res: std::result::Result<CommandOutput, String>| match res {
            Ok(out) => {
                if !allow_nonzero && !out.success() {
                    Err(CleanerError::CommandFailed {
                        program: program.to_string(),
                        args: owned_args.clone(),
                        status: Some(out.status_code),
                        stderr: if out.stderr.trim().is_empty() {
                            out.stdout.trim().to_string()
                        } else {
                            out.stderr.trim().to_string()
                        },
                    })
                } else {
                    Ok(out)
                }
            }
            Err(stderr) => {
                if allow_nonzero {
                    Ok(CommandOutput {
                        status_code: 1,
                        stdout: String::new(),
                        stderr,
                    })
                } else {
                    Err(CleanerError::CommandFailed {
                        program: program.to_string(),
                        args: owned_args.clone(),
                        status: Some(1),
                        stderr,
                    })
                }
            }
        };

        if let Some(res) = self
            .exact_responses
            .lock()
            .expect("lock exact")
            .get(&(program.to_string(), owned_args.clone()))
            .cloned()
        {
            return resolve_result(res);
        }

        if let Some(res) = self
            .program_responses
            .lock()
            .expect("lock program")
            .get(program)
            .cloned()
        {
            return resolve_result(res);
        }

        if self.command_exists(program) {
            Ok(CommandOutput::ok(""))
        } else {
            Err(CleanerError::CommandNotFound {
                program: program.to_string(),
            })
        }
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_internal(program, args, false)
    }

    fn run_allow_nonzero(&self, program: &str, args: &[&str]) -> Result<CommandOutput> {
        self.run_internal(program, args, true)
    }

    fn run_privileged_tasks(&self, tasks: &[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> {
        if tasks.is_empty() {
            return Ok(Vec::new());
        }

        let flattened: Vec<CommandSpec> = tasks
            .iter()
            .flat_map(|t| t.commands.iter().cloned())
            .collect();
        self.recorded_privileged_batches
            .lock()
            .expect("lock batches")
            .push(flattened);

        if let Some(handler) = self
            .privileged_tasks_handler
            .lock()
            .expect("lock tasks handler")
            .as_ref()
        {
            return handler(tasks);
        }

        Ok((0..tasks.len())
            .map(|task_index| PrivilegedTaskOutcome {
                task_index,
                exit_code: 0,
                output: String::new(),
            })
            .collect())
    }

    fn command_exists(&self, program: &str) -> bool {
        self.available
            .lock()
            .expect("lock available")
            .contains(program)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_runner_run_allow_nonzero_preserves_stdout_and_status() {
        let runner = SystemCommandRunner::new();
        let out = runner
            .run_allow_nonzero("/bin/sh", &["-c", "echo hello; echo err >&2; exit 7"])
            .expect("run_allow_nonzero should not Err on exit 7");
        assert!(!out.success());
        assert_eq!(out.status_code, 7);
        assert_eq!(out.stdout.trim(), "hello");
        assert_eq!(out.stderr.trim(), "err");
    }

    #[test]
    fn system_runner_with_cancel_terminates_running_process_promptly() {
        let token = CancelToken::new();
        let runner = SystemCommandRunner::new().with_cancel(token.clone());

        let cancel_handle = token.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            cancel_handle.cancel();
        });

        let start = std::time::Instant::now();
        let res = runner.run("/bin/sh", &["-c", "sleep 30"]);
        let elapsed = start.elapsed();
        canceller.join().expect("canceller thread");

        assert!(
            matches!(res, Err(CleanerError::Cancelled)),
            "expected Cancelled error, got: {res:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "expected prompt termination, took {elapsed:?}"
        );
    }

    #[test]
    fn system_runner_with_precancelled_token_skips_spawning() {
        let token = CancelToken::new();
        token.cancel();
        let runner = SystemCommandRunner::new().with_cancel(token);

        let res = runner.run("/nonexistent-binary-should-not-spawn", &[]);
        assert!(
            matches!(res, Err(CleanerError::Cancelled)),
            "expected Cancelled before spawn, got: {res:?}"
        );
    }

    #[test]
    fn resolve_pkexec_in_dirs_distinguishes_missing_and_non_setuid_binaries() {
        let empty = tempfile::tempdir().expect("empty tempdir");
        assert_eq!(
            SystemCommandRunner::resolve_pkexec_in_dirs([empty.path().to_path_buf()], false),
            (PkexecStatus::Missing, None)
        );

        let bin_dir = tempfile::tempdir().expect("bin tempdir");
        let fake_pkexec = bin_dir.path().join("pkexec");
        fs::write(&fake_pkexec, "#!/bin/sh\n").expect("write fake pkexec");
        let mut perms = fs::metadata(&fake_pkexec).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_pkexec, perms).expect("chmod 0755");

        assert_eq!(
            SystemCommandRunner::resolve_pkexec_in_dirs([bin_dir.path().to_path_buf()], false),
            (PkexecStatus::NotSetuidRoot, None)
        );
        assert_eq!(
            SystemCommandRunner::resolve_pkexec_in_dirs([bin_dir.path().to_path_buf()], true),
            (PkexecStatus::Usable, Some(fake_pkexec))
        );
    }
}
