# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`bit-janitor` is a single-crate Rust application ([ADR-0001](./adr/0001-initial-architecture.md)–[ADR-0005](./adr/0005-systemd-run0-privilege-escalation.md)) providing an Iced desktop GUI and a `clap` CLI for NixOS, Fedora, Arch Linux, openSUSE Tumbleweed, general Linux, and macOS (`aarch64-darwin`, `x86_64-darwin`).

## Module Boundaries

### `src/core/` (`bit_janitor::core`)

Pure domain engine, free of `clap`, `iced`, and `tokio`, separating pure logic from I/O shells:

- `cancel.rs` — `CancelToken` cooperative cancellation (`std::sync` + `libc::kill`) for read-only scans and their process groups.
- `platform/` (`mod.rs`, `os_release.rs`, `paths.rs`, `capabilities.rs`) — Mockable capability detector (`LinuxDistro`, `OsReleaseInfo` with `/usr/lib/os-release` fallback, `HostPaths` validating `$HOME`/`$USER`, `/run/booted-system` tracking, `resolve_nix_bin`, `HostCapabilities::detect`).
- `types/` (`mod.rs`, `policy.rs`, `models.rs`, `context.rs`), `error.rs` — `CleanerModule` trait (`short_name()`, `ModuleCategory`, `RetentionMode`, `is_relevant`), `ScanPolicy`, `ScanContext`, `CleanContext`, `OptInKind`, `ItemSelection`, `ScanReport`, `CleanReport`, `PrivilegedTask`, and `CleanerError` (including `Cancelled`).
- `privilege/` (`mod.rs`, `resolve.rs`, `classify.rs`, `batch.rs`) — `PrivilegeEscalator` (`Polkit`/`Run0`/`Pkexec`/`Osascript`/`Sudo`/`Auto`), `EffectiveEscalator`, `PkexecStatus`, `EscalationEnvironment`, nonce-delimited batch framing/parsing, and actionable failure classifiers.
- `session/` (`mod.rs`, `batch.rs`, `reconcile.rs`) — `ModuleCleanSession` (including `submit_privileged_item`), `PendingAction`, `SharedPrivilegedBatch`, and `execute_shared_privileged_batch`.
- `selection/` (`mod.rs`, `tests.rs`) — `CleanupSelection`, `SelectionSummary`, and `ModuleSelectionSummary` shared by GUI and CLI.
- `command/` (`mod.rs`, `process.rs`, `system.rs`, `mock.rs`) — `HostPlatform`, `CommandRunner` (`run_allow_nonzero`, `run_privileged_tasks`), `SystemCommandRunner` (`LC_ALL=C`, `Stdio::null()`, optional process-group cancel), and `MockCommandRunner`.
- `safety/` (`mod.rs`, `policy.rs`, `validate.rs`, `remove.rs`, `inspect.rs`), `sys.rs`, `format.rs` — Direct-delete path guards, cancellable inspection/removal helpers, `libc` `geteuid`/`isatty`/`statvfs`/`statfs`, and byte/sample-list formatting and parsing.
- `modules/` — `nix_common` (re-exporting `resolve_nix_bin` from `core::platform` plus `append_daemon_hint_if_needed`) and 16 module directories (`generations/`, `nix_store/`, `containers/`, `dev_caches/`, `system_temp/`, `trash/`, `fedora_dnf/`, `arch_pacman/`, `opensuse_zypper/`, `snapper/`, `flatpak/`, `coredumps/`, `macos_homebrew/`, `macos_xcode/`, `macos_apfs_snapshots/`, `macos_app_caches/`). See [modules.md](./modules.md).
- `Engine` (`src/core/mod.rs`, tests in `src/core/tests.rs`) — `default_modules()` filters `all_modules()` via `HostCapabilities::from_host_env` and `CleanerModule::is_relevant`. `scan_all` and `clean_all` isolate unexpected per-module errors (while propagating `CleanerError::Cancelled`), run user actions first, and reconcile queued `PrivilegedTask`s from one elevated batch (with dependency-aware `nix-collect-garbage` deduplication).

### `src/cli/` (`bit_janitor::cli`)

- `args.rs` — `clap` definitions (`modules`, `scan`, `clean`), `OptInKind` collection, and policy validation (flags in [cli.md](./cli.md)).
- `commands.rs` — Subcommand handlers, interactive confirmation, and injectable `cli::run_with` (`CliRuntime`) seam.
- `output/` (`json.rs`, `human.rs`) — Machine-readable JSON and human-readable renderers.

### `src/gui/` (`bit_janitor::gui`, feature `gui`)

Iced 0.14 dark-mode UI ("Midnight Utility System") with acyclic boundaries (`gui::app` → `gui::views` → `gui::state` & `gui::views::components`):

- `state.rs` — Pure `App` state, `Message`, `NavPage`, `AppPhase`, `LogEntry`/`LogFilter`, and log/summary accounting.
- `app/` (`mod.rs`, `update.rs`, `workers.rs`) — `App::boot`/`view`/subscriptions, message handlers, and dedicated OS-thread scan/clean workers (`std::thread::Builder` + `oneshot`) with close-request interception (`exit_on_close_request(false)` + `window::close_requests()`).
- `theme/` (`palette.rs`, `fonts.rs`, `containers.rs`, `controls.rs`), `copy.rs`, `icons.rs`, `widgets/ring.rs` — Palette, bundled static `IBM Plex Sans` and `IBM Plex Mono` OpenType fonts (SIL OFL-1.1 in `assets/fonts/`), platform copy helpers, inline SVGs, and `canvas`-drawn `HeroScanRing` / `ModuleGaugeRing`.
- `views/` (`components.rs`, `sidebar.rs`, `overview/`, `detail/`, `logs.rs`, `modal.rs`, `roadmap/`) — Top bar/badges/banners, 224px sidebar with `VolumeInfo` telemetry, Smart Scan hero and card grid, Module Detail table with `RetentionMode` controls, Caution modal, Execution Logs, and roadmap previews.

### `src/main.rs` & Tests

- `src/main.rs` — Dispatches to CLI when arguments are present, or launches the Iced GUI with no arguments (refusing UID `0`).
- `tests/` — `integration.rs` (end-to-end platform workflows) and `characterization.rs` (behavior-locking regression suite).
- `clippy.toml` — Production readability thresholds (`too-many-lines-threshold = 50`, `cognitive-complexity-threshold = 10`).

## Safety & Privilege Flow

1. **Non-root execution:** GUI and unprivileged scans/cleans run under a non-root UID (`geteuid() != 0`).
2. **Path guards & tool delegation:** `src/core/safety/` blocks protected system/store/user roots; package DBs and snapshots delegate to official tools.
3. **Single-prompt resilient batching ([ADR-0001](./adr/0001-initial-architecture.md)–[ADR-0005](./adr/0005-systemd-run0-privilege-escalation.md)):** Queued `PrivilegedTask`s run in one elevated invocation (skipped on `dry_run = true`) with a restricted root-owned Nix `PATH` and nonce-delimited per-task isolation:
   - **GUI:** Linux uses `PrivilegeEscalator::Polkit` (`run0` when systemd PID 1 is running, else setuid-root `pkexec`); macOS uses `PrivilegeEscalator::Osascript`.
   - **CLI:** Defaults to `--elevator auto`; interactive `sudo` inherits TTY stdin/stderr while non-TTY/`--json` uses `sudo -n`. `pkexec` must be setuid root (`uid == 0 && mode & 0o4000 != 0`) when non-root.

See [safety.md](./safety.md) for the user-facing summary.

## Packaging & Releases

- **`flake.nix`** — Supports `x86_64-linux`, `aarch64-linux`, `aarch64-darwin` on `nixos-unstable` (plus `x86_64-darwin` via overlay or `nixpkgs-26.05-darwin`). Exposes:
  - `packages.{default, bit-janitor}` (GUI + CLI, dual-licensed MIT + OFL-1.1; `.desktop`/SVG/`LD_LIBRARY_PATH` wrapper on Linux, `BitJanitor.app` + symlink on macOS)
  - `packages.{cli, bit-janitor-cli}` (`--no-default-features`, MIT)
  - `overlays.{default, bit-janitor}`
  - `nixosModules.default` (defaults `security.polkit.enable = true` for GUI) and `darwinModules.default`
  - `devShells.default` and `checks.{fmt, clippy, flake-outputs, default, cli}`
- **`.github/workflows/release.yml`** — Builds Linux `x86_64`/`aarch64` GUI (`glibc <= 2.35`) and static `*-linux-musl` CLI tarballs, plus macOS `aarch64`/`x86_64` `BitJanitor.app` `.zip` archives and CLI tarballs.
- **`assets/` & `packaging/`** — `assets/bit-janitor.{desktop,svg}`, `assets/fonts/` (`IBM Plex` + `OFL-IBM-Plex.txt`), `packaging/macos/{Info.plist,make-icns.sh}`, `packaging/homebrew/`, `packaging/aur/`, and `packaging/rpm/bit-janitor.spec`.
- **No Flatpak:** Direct host access and privilege escalation requirements are incompatible with Flatpak sandboxing.
