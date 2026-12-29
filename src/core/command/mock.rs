use super::{CommandOutput, CommandRunner, CommandSpec};
use crate::core::error::{CleanerError, Result};
use crate::core::privilege::PrivilegedTaskOutcome;
use crate::core::types::PrivilegedTask;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

type TasksBatchHandler =
    Arc<dyn Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync>;
type MockResponse = std::result::Result<CommandOutput, String>;

#[derive(Default)]
struct MockState {
    available: HashSet<String>,
    exact_responses: HashMap<String, Vec<(Vec<String>, MockResponse)>>,
    program_responses: HashMap<String, MockResponse>,
    recorded_commands: Vec<(String, Vec<String>)>,
    recorded_privileged_batches: Vec<Vec<CommandSpec>>,
    privileged_tasks_handler: Option<TasksBatchHandler>,
}

/// In-memory mock [`CommandRunner`] for deterministic unit and integration testing.
#[derive(Clone, Default)]
pub struct MockCommandRunner {
    state: Arc<Mutex<MockState>>,
}

impl MockCommandRunner {
    /// Creates an empty [`MockCommandRunner`].
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, MockState> {
        self.state.lock().expect("lock mock runner state")
    }

    /// Marks `program` as available via [`CommandRunner::command_exists`].
    pub fn with_available(self, program: impl Into<String>) -> Self {
        self.lock_state().available.insert(program.into());
        self
    }

    /// Marks multiple programs as available.
    pub fn with_available_all<I, S>(self, programs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        {
            let mut state = self.lock_state();
            for prog in programs {
                state.available.insert(prog.into());
            }
        }
        self
    }

    /// Registers an exact `(program, args)` response (and marks `program` as available).
    pub fn on_command(
        self,
        program: impl Into<String>,
        args: &[&str],
        output: MockResponse,
    ) -> Self {
        let prog = program.into();
        let args_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        {
            let mut state = self.lock_state();
            state.available.insert(prog.clone());
            let entries = state.exact_responses.entry(prog).or_default();
            if let Some((_, existing)) = entries.iter_mut().find(|(a, _)| a == &args_vec) {
                *existing = output;
            } else {
                entries.push((args_vec, output));
            }
        }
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
    pub fn on_program(self, program: impl Into<String>, output: MockResponse) -> Self {
        let prog = program.into();
        {
            let mut state = self.lock_state();
            state.available.insert(prog.clone());
            state.program_responses.insert(prog, output);
        }
        self
    }

    /// Sets a custom handler for [`CommandRunner::run_privileged_tasks`].
    pub fn on_privileged_tasks<F>(self, handler: F) -> Self
    where
        F: Fn(&[PrivilegedTask]) -> Result<Vec<PrivilegedTaskOutcome>> + Send + Sync + 'static,
    {
        self.lock_state().privileged_tasks_handler = Some(Arc::new(handler));
        self
    }

    /// Returns all unprivileged commands executed so far.
    pub fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.lock_state().recorded_commands.clone()
    }

    /// Returns all privileged command batches executed so far.
    pub fn recorded_privileged_batches(&self) -> Vec<Vec<CommandSpec>> {
        self.lock_state().recorded_privileged_batches.clone()
    }

    fn resolve_mock_result(
        program: &str,
        args: &[&str],
        allow_nonzero: bool,
        res: MockResponse,
    ) -> Result<CommandOutput> {
        let owned_args = || args.iter().map(|s| (*s).to_string()).collect();
        match res {
            Ok(out) if !allow_nonzero && !out.success() => Err(CleanerError::CommandFailed {
                program: program.to_string(),
                args: owned_args(),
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
                args: owned_args(),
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
        let (response, exists) = {
            let mut state = self.lock_state();
            state.recorded_commands.push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            let exact = state.exact_responses.get(program).and_then(|entries| {
                entries
                    .iter()
                    .find(|(stored_args, _)| {
                        stored_args.len() == args.len()
                            && stored_args
                                .iter()
                                .zip(args.iter())
                                .all(|(stored, actual)| stored == *actual)
                    })
                    .map(|(_, res)| res.clone())
            });
            let response = exact.or_else(|| state.program_responses.get(program).cloned());
            let exists = response.is_some() || state.available.contains(program);
            (response, exists)
        };

        if let Some(res) = response {
            return Self::resolve_mock_result(program, args, allow_nonzero, res);
        }

        if exists {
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
        let handler = {
            let mut state = self.lock_state();
            state.recorded_privileged_batches.push(flattened);
            state.privileged_tasks_handler.clone()
        };

        if let Some(handler) = handler {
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
        self.lock_state().available.contains(program)
    }
}
