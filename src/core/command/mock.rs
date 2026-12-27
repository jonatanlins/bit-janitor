use super::{CommandOutput, CommandRunner, CommandSpec};
use crate::core::error::{CleanerError, Result};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::PrivilegedTask;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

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

    fn resolve_mock_result(
        program: &str,
        owned_args: Vec<String>,
        allow_nonzero: bool,
        res: std::result::Result<CommandOutput, String>,
    ) -> Result<CommandOutput> {
        match res {
            Ok(out) if !allow_nonzero && !out.success() => Err(CleanerError::CommandFailed {
                program: program.to_string(),
                args: owned_args,
                status: Some(out.status_code),
                stderr: if out.stderr.trim().is_empty() {
                    out.stdout.trim().to_string()
                } else {
                    out.stderr.trim().to_string()
                },
            }),
            Ok(out) => Ok(out),
            Err(stderr) if allow_nonzero => Ok(CommandOutput {
                status_code: 1,
                stdout: String::new(),
                stderr,
            }),
            Err(stderr) => Err(CleanerError::CommandFailed {
                program: program.to_string(),
                args: owned_args,
                status: Some(1),
                stderr,
            }),
        }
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

        let exact = self
            .exact_responses
            .lock()
            .expect("lock exact")
            .get(&(program.to_string(), owned_args.clone()))
            .cloned();
        if let Some(res) = exact {
            return Self::resolve_mock_result(program, owned_args, allow_nonzero, res);
        }

        let fallback = self
            .program_responses
            .lock()
            .expect("lock program")
            .get(program)
            .cloned();
        if let Some(res) = fallback {
            return Self::resolve_mock_result(program, owned_args, allow_nonzero, res);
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
