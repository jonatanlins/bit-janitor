# ADR-0006: Cross-Platform Unattended Scheduled Clean Engine

- **Status:** Accepted (extends [ADR-0001](./0001-initial-architecture.md), [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md), [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md), [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md), and [ADR-0005](./0005-systemd-run0-privilege-escalation.md))
- **Date:** 2026-12-29

## Context

Users on NixOS, non-NixOS Linux distributions, and macOS want recurring background maintenance without remembering to launch the GUI or hand-author cron/timer definitions. However, unattended background execution introduces strict safety, platform, and packaging constraints:

1. **Zero interactive privilege prompts in background:** [ADR-0001](./0001-initial-architecture.md) through [ADR-0005](./0005-systemd-run0-privilege-escalation.md) enforce explicit, user-authorized elevation (`run0`, `pkexec`, `osascript`, `sudo`) with zero persistent root daemons or passwordless `sudo` rules. Background timers must never trigger surprise Polkit/SecurityAgent popups or fail on unattended root calls.
2. **Cross-platform OS schedulers:** Linux hosts predominantly run `systemd --user` timers (including NixOS, Fedora, Arch, and openSUSE), while minimal/container/non-systemd Linux hosts rely on user `crontab`, and macOS uses user `launchd` LaunchAgents (`~/Library/LaunchAgents`).
3. **Nix store executable stability:** On NixOS and standalone Nix installs, `std::env::current_exe()` resolves into `/nix/store/<hash>-bit-janitor-<ver>/bin/bit-janitor`. Embedding a store path directly in a user timer or LaunchAgent breaks after `nixos-rebuild` / `home-manager switch` plus garbage collection.
4. **Drift-free multi-day cadences & sleep resilience:** Standard cron and `launchd` calendar specs cannot express "every 2 days" or "every 3 days" cleanly across 28/30/31-day month boundaries without resetting on the 1st of the month, and laptops are frequently suspended across a scheduled 03:00 window.
5. **Dynamic module eligibility:** Consistent with [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md), neither the scheduler core nor CLI/GUI views may hardcode module ID lists when deciding which cleaners can run unattended.

## Decision

1. **Strict Non-Root Unattended Invariant & Profile Model (`src/core/schedule/model.rs`, `CleanerModule::unattended_support`):**
   - Extend `CleanerModule` with `unattended_support(&self, platform: HostPlatform) -> UnattendedSupport` (`safe_items`, `moderate_items`, `has_root_only_items`), with a default derived from `requires_root_for(platform)` and `risk_level()` plus explicit overrides on mixed modules (`generations`, `nix_store`, `arch_pacman`, `flatpak`, `system_temp`).
   - Enforce a hard invariant during every scheduled run: **no `ScanItem` with `requires_root == true` is ever selected or executed**, regardless of profile or opt-ins. As defense-in-depth, `execute_unattended_clean` wraps the `CommandRunner` in `UnprivilegedOnlyRunner`, which unconditionally rejects `run_privileged_tasks` with `CleanerError::PrivilegeEscalationFailed`.
   - Define two unattended profiles:
     - `ScheduleProfile::Safe` (default): cleans only `RiskLevel::Safe`, non-root, default-selected items plus explicitly enabled safe unprivileged opt-ins (`OptInKind::NixStoreOptimise`).
     - `ScheduleProfile::Complete`: cleans all non-root default-selected items (`Safe` and `Moderate`, including Trash, unused container images/build caches, Home Manager generations respecting `RetentionPolicy`, and stale Nix GC roots), plus explicitly enabled unprivileged opt-ins (`ContainerVolumes`, `NixStoreOptimise`, `XcodeArchives`).
   - Reject root-only `OptInKind` variants (`DnfAutoremove`, `PacmanOrphans`, `ApfsSnapshots`, `OstreeRollback`) during `ScheduleConfig::validate()` with `CleanerError::InvalidConfig`.

2. **OS-Native User-Level Scheduler Backends (`src/core/schedule/backend/`):**
   - Route all external scheduler commands through `CommandRunner` (`systemctl`, `crontab`, `launchctl`) so every backend is 100% unit-testable with `MockCommandRunner` and `tempfile`.
   - **Deterministic up-front backend detection (`detect_backend`):**
     - **macOS:** `Launchd` when `launchctl` exists, else `Unavailable`.
     - **Linux:** `SystemdUser` when `/run/systemd/system` exists, `systemctl` exists, and `systemctl --user show-environment` succeeds; otherwise `Cron` when `crontab` exists; otherwise `Unavailable`.
     - Enabling a schedule when `Unavailable` fails loudly with `CleanerError::SchedulerUnavailable` (no silent fallback to an in-app polling daemon).
   - **Linux `systemd --user`:** manages `bit-janitor-scheduled-clean.service` (`Type=oneshot`, `Nice=10`, `IOSchedulingClass=idle`, properly quoted/escaped `ExecStart`) and `bit-janitor-scheduled-clean.timer` (`Persistent=true`, `RandomizedDelaySec=5m`, `WantedBy=timers.target`) under `$XDG_CONFIG_HOME/systemd/user/`. Clears stale `Persistent=true` state via `systemctl --user clean --what=state` on disable (before deleting unit files) and on activation/cadence resets (before `enable --now`, while preserving catch-up state on non-cadence edits), checks both `is-enabled` and `is-active` during inspection, and rolls back unit files if activation fails.
   - **Linux `crontab` fallback:** manages a marker-delimited block (`# BEGIN bit-janitor scheduled-clean` .. `# END bit-janitor scheduled-clean`) while preserving all surrounding user crontab lines, failing loudly with `CleanerError::ParseError` on unterminated `# BEGIN` markers. Emits a safe system `PATH` and appends output (`>> '<log_file>' 2>&1`) to `paths.log_file`, recognizes both Vixie and BusyBox/Alpine empty-crontab messages, removes empty crontabs cleanly via `crontab -r` when disabling the sole managed block, and installs updates via a mode-`0600` temporary file removed immediately afterward.
   - **macOS `launchd`:** manages `~/Library/LaunchAgents/io.github.jonatanlins.bit-janitor.scheduled-clean.plist` (`ProcessType=Background`, `LowPriorityIO=true`, `RunAtLoad=false`, XML-escaped paths, logs under `~/Library/Logs/io.github.jonatanlins.bit-janitor/scheduled-clean.log`) and loads/unloads in domain `gui/<uid>` via `launchctl bootout` and `launchctl bootstrap`. Rolls back plist files (attempting to re-bootstrap a displaced prior agent) on `bootstrap` failure, and propagates real `bootout` errors on disable instead of deleting the plist while the agent remains loaded.
   - **Nix executable stability (`resolve_executable_path`):** when `current_exe()` lives under `/nix/store/`, prefer an existing stable profile symlink in order: `/run/current-system/sw/bin/bit-janitor`, `~/.nix-profile/bin/bit-janitor`, `/etc/profiles/per-user/<user>/bin/bit-janitor`, `$XDG_STATE_HOME/nix/profile/bin/bit-janitor`, `/nix/var/nix/profiles/default/bin/bit-janitor`.

3. **Drift-Free Cadence Calculation & Due-Gate (`src/core/schedule/calc.rs`):**
   - Support `Daily`, `Every2Days`, `Every3Days`, `Weekly` (`Mon`..`Sun`), and `Monthly` (day `1..=28`) with validated `TimeOfDay` (`00:00`..`23:59`, default `03:00`).
   - Perform local-timezone calendar math with DST-safe resolution (choosing the earliest instant on ambiguous fall-back times and advancing past spring-forward gaps without panicking).
   - For `Daily`, `Weekly`, and `Monthly`, the OS scheduler fires on exact calendar specs and the runner enforces a 10-minute deduplication window against `last_scheduled_run_at`.
   - For `Every2Days` and `Every3Days`, the OS scheduler fires daily at the configured `HH:MM` (with `Persistent=true` on systemd) and `bit-janitor schedule run --scheduled` gates execution against `anchor_date` (the first due local date when `last_scheduled_run_at` is `None`) and `last_scheduled_run_at` (anchored to the run's `started_at`, with a rollover adjustment when a `23:xx` slot starts at `00:00`–`00:14`) with a 5-minute early tolerance and automatic catch-up when a scheduled slot was missed during sleep. Post-run timestamp updates re-read `schedule.json` before persisting so concurrent user edits or disables are never overwritten.

4. **Versioned Config, Bounded History, Atomic I/O & Advisory Locking (`src/core/schedule/store.rs`):**
   - Store schedule state in platform-idiomatic user directories:
     - Linux: `$XDG_CONFIG_HOME/bit-janitor/schedule.json`, `$XDG_STATE_HOME/bit-janitor/schedule-history.json`, `$XDG_STATE_HOME/bit-janitor/schedule.lock`, `$XDG_STATE_HOME/bit-janitor/scheduled-clean.log` (adding `xdg_config_home: Option<PathBuf>` to `HostPaths`).
     - macOS: `~/Library/Application Support/io.github.jonatanlins.bit-janitor/{schedule.json,schedule-history.json,schedule.lock}` and `~/Library/Logs/io.github.jonatanlins.bit-janitor/scheduled-clean.log`.
   - Write all JSON and unit/plist files atomically via sibling temp files + `rename`.
   - Cap `schedule-history.json` to `MAX_HISTORY_ENTRIES = 100` entries (newest-first).
   - Prevent overlapping runs with a zero-`unsafe` non-blocking advisory lock (`std::fs::File::try_lock()`, stabilized in Rust 1.89, MSRV 1.90), returning `CleanerError::ScheduleLocked` on contention.
   - Fail loudly on corrupt JSON or unsupported `schema_version` instead of silently resetting to defaults, and register/remove OS scheduler entries before committing `schedule.json` so disk state and OS scheduler state stay consistent on failure.

## Alternatives Considered

- **System-wide root timers (`systemd` system units / macOS LaunchDaemons / passwordless `sudo`):** Rejected because unattended privileged deletion expands the security blast radius and violates the explicit-consent privilege model established in [ADR-0001](./0001-initial-architecture.md)–[ADR-0005](./0005-systemd-run0-privilege-escalation.md).
- **In-app background daemon or tray resident process:** Rejected because BitJanitor is an on-demand tool; requiring a resident GUI process consumes memory, breaks headless CLI workflows, and duplicates native OS schedulers.
- **Using cron `*/2` day-of-month expressions for multi-day intervals:** Rejected because `*/2` resets irregularly at month boundaries (31st -> 1st runs on consecutive days) and cannot track catch-up runs across laptop sleep.
- **Adding third-party crates (`fs2`, `plist`, `cron`):** Rejected per `AGENTS.md` dependency discipline because Rust 1.90 provides `File::try_lock()` in `std`, the generated LaunchAgent plist schema is small and static, and marker-block cron management requires ~40 lines of pure Rust.

## Consequences

- **Positive:** Native, zero-daemon, zero-prompt background cleaning across NixOS, Linux (systemd and non-systemd), and macOS; 100% deterministic offline unit tests with `MockCommandRunner`, injectable clocks, and `tempfile`; zero new third-party dependencies and zero `unsafe` code in the scheduling engine; consistent module eligibility metadata shared across core, CLI, and GUI.
- **Negative / Trade-offs:** Root-only system modules (`fedora_dnf`, `opensuse_zypper`, `snapper`, `coredumps`, `apfs_snapshots`) and root-only portions of mixed modules (`system_temp:journal`, system Flatpak runtimes, system NixOS generations, `paccache`) are intentionally excluded from unattended background runs and remain manual interactive/CLI operations; `Every2Days`/`Every3Days` wake the CLI once daily to check the lightweight due-gate on non-due days.
