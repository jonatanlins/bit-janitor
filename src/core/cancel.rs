use crate::core::error::{CleanerError, Result};
use std::collections::HashSet;
use std::fmt;
use std::process::{Child, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct CancelState {
    cancelled: bool,
    active_pgids: HashSet<u32>,
}

struct CancelInner {
    cancelled: AtomicBool,
    state: Mutex<CancelState>,
}

/// Cooperative cancellation token for read-only scan operations and their subprocesses.
///
/// Uses only `std::sync` primitives and `libc::kill` so `src/core/` stays free of async runtimes.
/// Active scan subprocesses are spawned in their own process group (`process_group(0)`) and
/// terminated immediately via `SIGKILL` when [`CancelToken::cancel`] is called.
#[derive(Clone)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

impl CancelToken {
    /// Creates a new, non-cancelled [`CancelToken`].
    pub fn new() -> Self {
        Self {
            inner: Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                state: Mutex::new(CancelState::default()),
            }),
        }
    }

    /// Returns `true` if cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Returns `Err(CleanerError::Cancelled)` if cancellation has been requested.
    pub fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            Err(CleanerError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Marks this token cancelled and terminates any registered active subprocess groups.
    pub fn cancel(&self) {
        let pgids: Vec<u32> = {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.cancelled = true;
            self.inner.cancelled.store(true, Ordering::Release);
            state.active_pgids.drain().collect()
        };

        for pgid in pgids {
            Self::kill_process_group(pgid);
        }
    }

    /// Registers a spawned child process group ID unless already cancelled.
    ///
    /// Returns `false` if cancellation was already triggered before registration completed.
    pub(crate) fn register_pgid(&self, pid: u32) -> bool {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.cancelled {
            return false;
        }
        state.active_pgids.insert(pid);
        true
    }

    /// Polls `child.try_wait()` under the cancellation lock so PID reaping and unregistering
    /// happen atomically with respect to [`CancelToken::cancel`], preventing PID-reuse races.
    pub(crate) fn try_wait_and_unregister(
        &self,
        child: &mut Child,
        program: &str,
    ) -> Result<Option<ExitStatus>> {
        let pid = child.id();
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state.cancelled {
                state.active_pgids.remove(&pid);
            } else {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        state.active_pgids.remove(&pid);
                        return Ok(Some(status));
                    }
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        state.active_pgids.remove(&pid);
                        return Err(CleanerError::io(program, err));
                    }
                }
            }
        }

        Self::kill_process_group(pid);
        let _ = child.wait();
        Err(CleanerError::Cancelled)
    }

    /// Sends `SIGKILL` to the process group identified by `pid`.
    pub(crate) fn kill_process_group(pid: u32) {
        #[cfg(unix)]
        {
            if let Ok(pgid) = libc::pid_t::try_from(pid)
                && pgid > 0
            {
                // SAFETY: sending SIGKILL to a negative pid targets our dedicated child process
                // group (spawned with `process_group(0)`), and ESRCH is harmless if already exited.
                unsafe {
                    libc::kill(-pgid, libc::SIGKILL);
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_token_starts_uncancelled_and_cancel_propagates_to_clones() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        assert!(token.check().is_ok());

        clone.cancel();
        assert!(token.is_cancelled());
        assert!(clone.is_cancelled());
        assert!(matches!(token.check(), Err(CleanerError::Cancelled)));
        assert!(!token.register_pgid(42));
    }
}
