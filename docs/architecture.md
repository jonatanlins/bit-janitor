# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`bit-janitor` is a single-crate Rust application (MSRV `1.90`) providing both an Iced desktop GUI and a `clap` CLI for Nix-first multi-OS disk cleaning and maintenance across NixOS, Fedora, Arch Linux, openSUSE Tumbleweed, general Linux distributions, and macOS (`aarch64-darwin` and `x86_64-darwin`).

See the ADRs for core design decisions:
[ADR-0001](./adr/0001-initial-architecture.md) (initial architecture),
[ADR-0002](./adr/0002-cross-distro-linux-and-privilege-escalation.md) (cross-distro Linux),
[ADR-0003](./adr/0003-macos-support-and-cross-platform-privileges.md) (macOS),
[ADR-0004](./adr/0004-multi-os-module-registry-and-resilient-batching.md) (capability-aware registry & resilient batching),
[ADR-0005](./adr/0005-systemd-run0-privilege-escalation.md) (systemd `run0` & setuid `pkexec`),
[ADR-0006](./adr/0006-disk-analyzer.md) (strictly read-only disk analyzer & observational insights), and
[ADR-0007](./adr/0007-cross-platform-scheduled-clean.md) (cross-platform unattended scheduled clean).

## Module Boundaries

- **`src/core/` (`bit_janitor::core`)** — Pure domain engine decoupled from `clap`, `iced`, and `tokio`:
  - `cancel.rs` — Cooperative cancellation token with process-group termination for read-only scans.
  - `platform/` — Mockable host capability detection (`/etc/os-release` with `/usr/lib/os-release` fallback, validated `HostPaths`, Nix binary resolution).
  - `types/` & `error.rs` — `CleanerModule` (with `unattended_support` metadata), `ScanPolicy`, `ScanContext` (supports pre-detected capability reuse), `CleanContext` (supports cached scan reuse and fallible opt-in checks), `ScanItem` builders, `ScanReport`, `CleanReport`, and `CleanerError` (including `Cancelled`, `CleanFailed`, `SerializationError`, `SchedulerUnavailable`, and `ScheduleLocked`).
  - `privilege/` — Escalator resolution (`Polkit`/`Run0`/`Pkexec`/`Osascript`/`Sudo`/`Auto`), nonce-delimited batch framing/parsing, and conservative escalation failure classification.
  - `session/` — `ModuleCleanSession` unifying dry-run, unprivileged, cached-scan reuse, and privileged batch reconciliation across modules.
  - `selection/` — Shared category/item selection state and summaries for GUI and CLI, plus the `CleanTier::{Basic, Advanced}` split used by the GUI.
  - `disk_breakdown/` — Read-only estimate of disk use by personal files, apps, junk, and system ([ADR-0008](./adr/0008-clean-tiers-and-capsule-ui.md)).
  - `schedule/` — Cross-platform unattended scheduled clean engine ([ADR-0007](./adr/0007-cross-platform-scheduled-clean.md)):
    - `model.rs` & `calc.rs` — Versioned config/history types (`ScheduleConfig`, `ScheduleProfile::{Safe, Complete}`, `ScheduleFrequency`), DST-safe local-timezone cadence math, 10-minute deduplication window, and multi-day (`Every2Days`/`Every3Days`) due-gate with 5-minute early tolerance and catch-up after sleep.
    - `backend/` (`systemd.rs`, `cron.rs`, `launchd.rs`) — Native user-level OS scheduler backends routed through `CommandRunner` (Linux `systemd --user` timers with marker-delimited `crontab` fallback; macOS `~/Library/LaunchAgents` XML plists loaded in `gui/<uid>`) plus Nix store stable-symlink executable resolution (`resolve_nix_stable_executable`).
    - `store.rs` — Atomic sibling-temp-file JSON/unit writes (`schedule.json`, `schedule-history.json` capped at `100` entries) and `SchedulePaths` resolution (including `scheduled-clean.log`, appended to by cron/`launchd`) under XDG config/state dirs on Linux and `~/Library/{Application Support,Logs}/io.github.jonatanlins.bit-janitor/` on macOS, plus zero-`unsafe` exclusive advisory locking via `std::fs::File::try_lock()` on `schedule.lock` and `File::lock()` on `schedule-config.lock` and `schedule-history.lock`.
    - `runner.rs` — Orchestrates status inspection, backend-first config updates, and strictly unprivileged execution (`requires_root` items are unconditionally excluded; root-only opt-ins are rejected at validation time).
  - `command/` — `CommandRunner` trait, `SystemCommandRunner` (caching its resolved escalator), process capture with cancellation, and `MockCommandRunner`.
  - `safety/`, `sys.rs`, `format.rs` — Direct-delete path guards, strict base-directory containment (`assert_safe_direct_delete_under`, `safe_remove_*_under`), symlink refusal, `libc` system queries, and byte/sample formatting.
  - `modules/` — Independent `CleanerModule` implementations organized as `<module>/` directories separating parsers, policy/target tables, and I/O shells (see [modules.md](./modules.md)):
    - Nix: `generations/`, `nix_store/`.
    - Cross-platform core: `containers/`, `dev_caches/`, `system_temp/`, `trash/`.
    - Linux distros: `fedora_dnf/`, `arch_pacman/`, `opensuse_zypper/`, `snapper/`, `flatpak/`, `coredumps/`.
    - macOS: `macos_homebrew/`, `macos_xcode/`, `macos_apfs_snapshots/`, `macos_app_caches/`.
  - `analyzer/` (`classify.rs`, `dir_walk.rs`, `files.rs`, `insights.rs`, `scanner/`, `types.rs`) — Strictly read-only, arena-backed (`AnalysisTree`), bounded (`max_files_per_dir`, `max_nodes`, capped open directory handles), cooperative-cancellable directory analyzer performing descriptor-relative `O_NOFOLLOW` traversal, recording both `allocated_bytes` and `apparent_bytes`, deduplicating Unix hardlinks, skipping virtual/firmlink mounts, preserving omitted category totals, and emitting neutral observational `AnalyzerInsight` items (`compute_insights`). Never imports `safety/` or `command/`.
  - `Engine` (`src/core/mod.rs`) — Capability-filtered registry (`for_capabilities`, `all_modules`, `default_modules`). `scan_all` and `clean_all` isolate unexpected per-module errors (propagating only `Cancelled`) and reconcile privileged tasks from a single elevated batch.
- **`src/cli/` (`bit_janitor::cli`)** — `clap` frontend (`args.rs` with `Commands::{Scan, Clean, Modules, Analyze, Schedule}` and flattened `PolicyArgs`, `commands.rs` with injectable runtime seam and cached preview reuse, `schedule.rs` for `schedule status|set|disable|history|run`, and `output/{human,json,schedule}.rs` renderers; flags in [cli.md](./cli.md)).
- **`src/gui/` (`bit_janitor::gui`, feature `gui`)** — Iced 0.14 dark-mode UI with acyclic boundaries (`gui::app` → `gui::views` → `gui::state` & `gui::views::components`):
  - `state.rs`, `schedule_state.rs`, & `app/` (`mod.rs`, `update.rs`, `workers.rs`, `analyzer.rs`, `schedule.rs`) — Pure state, scheduled-clean UI state (`ScheduleUiState`, `ScheduleMessage`, `ScheduleBackendMode`), message handlers (cancel-and-restart scan flow, independent `AnalyzerState` background runs, and auto-saving schedule updates), and OS-thread workers with panic-payload reporting and cached capability/scan reuse.
  - `theme/`, `copy.rs`, `icons.rs`, `widgets/` (`ring.rs`, `breakdown.rs`, `disk_bars.rs`) — Palette, bundled static Inter and IBM Plex Mono fonts (`assets/fonts/`, SIL OFL-1.1), platform copy, inline `#FFFFFF`-stroked SVGs, canvas progress ring, segmented breakdown bar, and disk usage bars.
  - `views/` — Shared banners/badges/buttons (`components.rs`), top navigation (`nav.rs`), Basic and Advanced clean pages (`views/clean/`), detail table with retention controls, caution/close confirmation modals, logs view, interactive read-only Disk Analyzer (`views/analyzer/`), and scheduled clean screen (`views/scheduled/{mod,hero,cadence,scope,history}.rs`).
- **`src/main.rs`** — Dispatches to CLI when arguments are given, or launches the Iced GUI when invoked with no arguments (refusing to run GUI as root).
- **`tests/` & `clippy.toml`** — `tests/integration/` (end-to-end platform workflows), `tests/characterization/` (behavior-locking regression suite), and `clippy.toml` production complexity thresholds (`too-many-lines-threshold = 50`, `cognitive-complexity-threshold = 10`).

## Safety & Privilege Escalation

1. **Non-root GUI:** The GUI and unprivileged scans/cleans always execute as the invoking user (`geteuid() != 0`).
2. **Path Protection & Tool Delegation:** Safety guards forbid direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/private/etc`, package DBs/caches (`/var/lib/{rpm,dnf,pacman,flatpak}`, `/var/cache/pacman/pkg`), SIP roots (`/System/Library`, `/System/Applications`), system roots, `$HOME`, and protected user folders (case-insensitive on macOS APFS). Direct removals in temp/trash/GC-root paths use strict base-directory containment. Package DB and snapshot mutations always delegate to official platform tools.
3. **Single-Prompt, Task-Resilient Batching:** Root-required tasks across all modules run in at most one elevated invocation per clean run (`run0` / `pkexec` / `osascript` / `sudo` / direct `sh`). Nonce-delimited markers isolate failures per task while preserving fail-fast ordering inside a single task.
   - **GUI:** `Polkit` on Linux (preferring SUID-free `run0` when systemd is running, else setuid-root `pkexec`) and `Osascript` on macOS.
   - **CLI:** `--elevator auto` by default (direct `sh` as UID 0; graphical Linux: `run0` → setuid `pkexec` → `sudo`; headless Linux: `sudo` → `run0` → setuid `pkexec`; macOS: `sudo` → `osascript`). Non-interactive `clean --json` requires `--yes` or `--dry-run`.
4. **Strict Read-Only Disk Analyzer Boundary:** `src/core/analyzer/`, `bit-janitor analyze`, and `src/gui/views/analyzer/` perform only read-only metadata/directory inspection (descriptor-relative `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `fstatat(..., AT_SYMLINK_NOFOLLOW)`, `fdopendir`/`readdir`, and `core::sys::disk_usage`). They never delete, modify, truncate, or move files, never invoke cleaners or `CommandRunner`, expose zero deletion controls (offering only `Copy Path` and OS file-manager `Reveal` helpers), and emit strictly observational insights without file-removal advice.
5. **Unprivileged Unattended Scheduled Runs:** Scheduled clean execution (`src/core/schedule/runner.rs`) unconditionally excludes every `ScanItem` with `requires_root == true` and rejects root-only opt-ins during validation so background OS triggers never escalate privileges or prompt interactively. Overlapping runs fail fast via `std::fs::File::try_lock()`.

See [safety.md](./safety.md) for the user-facing summary.

## Packaging & CI

- **Nix Flake (`flake.nix`, `nix/`):** Reads `version` and `edition` directly from `Cargo.toml`. Provides `packages.{default,cli}`, `apps`, `overlays.default`, `nixosModules.default`, `darwinModules.default`, `devShells.default`, and `checks.{fmt,clippy,flake-outputs,default,cli}`.
  - `supportedSystems` covers `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` on `nixos-unstable` (`x86_64-darwin` via overlay or `nixpkgs-26.05-darwin`).
- **Releases & Distro Packaging:** `packaging/macos/` (`Info.plist`, `make-icns.sh`, `package-app.sh`), `packaging/homebrew/`, `packaging/aur/`, `packaging/rpm/bit-janitor.spec`, and `.github/workflows/release.yml` (scoped permissions, env-bound inputs, draft-first immutable-safe publishing via `release-please` with `draft` + `force-tag-creation` → build → draft-state guard → asset upload → publish, and `overwrite_assets` dispatch guard).
- **Shared CI Action:** `.github/actions/install-linux-gui-deps/` installs Linux GUI build dependencies for both `ci.yml` and `release.yml`. `ci.yml` enforces MSRV (`1.90`). `ci.yml` runs one job per system (Linux and macOS), each with all its Rust and Nix checks. `release.yml` builds all four macOS archives in one job, because GitHub often has no macOS runner available.
- **No Flatpak:** Intentionally avoided due to direct host path, socket, and privilege escalation requirements incompatible with sandboxing.
