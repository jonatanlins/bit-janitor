# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`bit-janitor` is a single-crate Rust application (see [ADR-0001](./adr/0001-initial-architecture.md), [ADR-0002](./adr/0002-cross-distro-linux-and-privilege-escalation.md), [ADR-0003](./adr/0003-macos-support-and-cross-platform-privileges.md), [ADR-0004](./adr/0004-multi-os-module-registry-and-resilient-batching.md), and [ADR-0005](./adr/0005-systemd-run0-privilege-escalation.md)) providing both an Iced desktop GUI and a `clap` CLI for Nix-first multi-OS disk cleaning and maintenance across NixOS, Fedora, Arch Linux, openSUSE Tumbleweed, general Linux distributions, and macOS (`aarch64-darwin` and `x86_64-darwin`).

## Module Boundaries

- **`src/core/` (`bit_janitor::core`)** — Pure domain engine, completely decoupled from `clap`, `iced`, and `tokio`:
  - `cancel.rs`: `CancelToken` cooperative cancellation primitive using `std::sync` + `libc::kill` for read-only scans and their dedicated process groups.
  - `platform.rs`: Mockable host capability detector (`LinuxDistro`, `OsReleaseInfo` parsing `/etc/os-release` with `/usr/lib/os-release` fallback, `HostPaths` with `$HOME`/`$USER` validation and `/run/booted-system` tracking, `HostCapabilities::detect`) driving dynamic module registration.
  - `types.rs` / `error.rs`: `CleanerModule` trait (including `short_name()`, `ModuleCategory`, `RetentionMode`, `is_relevant(&self, &HostCapabilities)`), `ScanPolicy`, `ScanContext` (carries `HostPlatform`, `HostCapabilities`, `HostPaths`, `ScanPolicy`, `CancelToken`; provides `for_home`, `for_macos_home`, `from_host`, `with_cancel`, and `refresh_capabilities`), `OptInKind`, `ItemSelection`, `CleanContext`, `ScanReport` (`for_module`, `unavailable`), `CleanReport`, `PrivilegedTask` (with `item_ids`), and `CleanerError` (including `Cancelled`).
  - `privilege.rs`: `PrivilegeEscalator` (`Polkit`/`Run0`/`Pkexec`/`Osascript`/`Sudo`/`Auto`), `EffectiveEscalator`, `PkexecStatus`, `EscalationEnvironment`, `PrivilegedTaskOutcome`, resilient nonce-delimited batch framing/parsing (`run0`/`pkexec`/`sudo`/`osascript`), and actionable escalation failure classifiers (including `pkexec must be setuid root` and `run0` Polkit/systemd errors).
  - `session.rs`: `ModuleCleanSession`, `PendingAction`, `SharedPrivilegedBatch`, and `execute_shared_privileged_batch` unifying standalone and multi-module privileged batch execution and failure reconciliation.
  - `selection.rs`: `CleanupSelection`, `SelectionSummary`, and `ModuleSelectionSummary` encapsulating consistent category/item selection and summary calculations for both GUI and CLI.
  - `command.rs`: `HostPlatform`, `CommandRunner` trait (including `run_allow_nonzero` and `run_privileged_tasks`), `SystemCommandRunner` (`LC_ALL=C`, `Stdio::null()` on captured commands, optional `with_cancel` process-group termination for read-only scans), and `MockCommandRunner`.
  - `safety.rs` / `sys.rs` / `format.rs`: Direct-delete path guards (`assert_safe_direct_delete`, `assert_safe_user_clean_dir`), deepened inspection/removal helpers (`inspect_user_clean_dir`, `inspect_user_clean_dir_cancellable`, `resolve_safe_user_clean_dirs`, `measure_path_bytes_cancellable`, `measure_cache_dir`, `measure_cache_dir_cancellable`, `safe_remove_dir_contents_filtered`, `safe_remove_user_dir_contents`) protecting `/nix/store`, `/nix/var/nix/profiles`, package/system databases (`/var/lib/{rpm,dnf,pacman,flatpak}`, `/var/cache/pacman/pkg`), Linux & macOS system/SIP/`/private/*` roots, `/var/cache/{dnf,libdnf5,zypp}`, `/root`, `$HOME`, and critical user directories (`~/Library`, `~/Library/{Caches,Logs,Developer,Developer/Xcode}`, `~/Documents`, with case-insensitive matching on macOS APFS), `libc` `geteuid`/`isatty`/`statvfs`/`statfs`, and human byte formatting/parsing.
  - `modules/`: `nix_common` (shared `resolve_nix_bin` and `append_daemon_hint_if_needed`) plus 16 independent `CleanerModule` implementations:
    - Nix: `generations`, `nix_store`.
    - Cross-platform core: `containers`, `dev_caches`, `system_temp`, `trash`.
    - Fedora: `fedora_dnf` (DNF4/DNF5 caches, opt-in `autoremove`, `rpm-ostree cleanup`).
    - Arch Linux: `arch_pacman` (`paccache -r` version retention `>= 1`, opt-in `pacman -Rns` orphans, `yay`/`paru` caches preserving `vcs.json`/`devel.toml`).
    - openSUSE: `opensuse_zypper` (`zypper clean --all`, `purge-kernels`), `snapper` (`snapper --utc --csvout`, `btrfs subvolume get-default /` cross-check, `#0`/active/default/`important=yes` protection, atomic pre/post pairs, explicit ID deletion).
    - Cross-distro Linux: `flatpak` (`flatpak uninstall --unused`), `coredumps` (`/var/lib/systemd/coredump` regular `core.*` files + `coredumpctl` fallback).
    - macOS: `homebrew` (`brew cleanup -s` + `~/Library/Caches/Homebrew`, graduated from `dev_caches`), `xcode` (`DerivedData`, opt-in `Archives`, `xcrun simctl delete unavailable`), `apfs_snapshots` (strict `tmutil` local Time Machine snapshots ignoring `com.apple.os.update-*`), `macos_caches` (static compile-time allowlist only).
  - `Engine`: `Engine::default_modules()` delegates to `HostCapabilities::from_host_env` + `Engine::for_capabilities` (filtering `Engine::all_modules()` via `CleanerModule::is_relevant`); `Engine::all_modules()` exposes the full 16-module catalog. `scan_all` and `clean_all` isolate unexpected per-module errors (while propagating `CleanerError::Cancelled`), run user-level actions first, and reconcile queued `PrivilegedTask`s per task from a single elevated batch via `SharedPrivilegedBatch` (with dependency-aware `nix-collect-garbage` deduplication).
- **`src/cli/` (`bit_janitor::cli`)** — `clap` command parsing (`modules [--all] [--json]`, `scan [--all-modules]`, `clean [--include-*] [--elevator <auto|run0|pkexec|osascript|sudo>]`), injectable `cli::run_with` (`CliRuntime`) seam, `CleanupSelection`-backed preview summary, interactive confirmation, human-readable summary tables, and `--json` output.
- **`src/gui/` (`bit_janitor::gui`, feature `gui`)** — Iced 0.14 dark-mode ("Midnight Utility System") UI backed by `CleanupSelection` state and `gui::copy` platform-specific helpers, running scan/clean tasks on dedicated OS threads (`std::thread::Builder` + `iced::futures::channel::oneshot`) to avoid blocking Tokio's `BlockingPool` shutdown on exit, intercepting close requests (`exit_on_close_request(false)` + `window::close_requests()`) to cancel active scans immediately and confirm closing during active cleanups, with a 224px navigation sidebar + `VolumeInfo` root/data filesystem telemetry card, Smart Scan centerpiece with `canvas`-drawn `HeroScanRing` and responsive 1–4 column `ModuleGaugeRing` card grid (`icons.rs` inline SVGs), Module Detail table with `RetentionMode`-driven controls and `~`-shortened monospace paths, dynamic Caution confirmation modal, full-page timestamped/filterable Execution Logs, and Coming Soon roadmap previews (`Disk Analyzer`, `Scheduled Clean`).
- **`src/main.rs`** — Entrypoint dispatching to CLI when subcommands/flags are given, or launching the Iced GUI when invoked with no arguments (refusing to launch GUI as root).

## Safety & Privilege Escalation Flow

1. **Non-root Execution:** The GUI and non-privileged scans/cleans always execute under the regular user UID (`geteuid() != 0`).
2. **Path Protection & Official Tool Delegation:** `safety::assert_safe_direct_delete` and `safety::assert_safe_user_clean_dir` forbid direct deletion of `/nix/store`, `/nix/var/nix/profiles`, distro package DBs/caches (`/var/lib/{rpm,dnf,pacman,flatpak}`, `/var/cache/pacman/pkg`), `/System/Library`, `/System/Applications`, system/SIP roots, `$HOME`, and protected user folders (`~/Library`, `~/Library/{Caches,Logs,Developer,Developer/Xcode}`, `~/Documents`, etc.). Mutating package DBs or snapshots delegates exclusively to official tools (`nix*`, `dnf*`, `rpm-ostree`, `paccache`/`pacman`, `zypper`, `snapper`, `flatpak`, `brew`, `xcrun`, `tmutil`).
3. **Single-Prompt, Task-Resilient Batch Escalation (ADR-0001..0005):** During `Engine::clean_all`, modules needing root enqueue `PrivilegedTask` specs into a shared queue. Once user-level actions finish, `Engine` runs one elevated invocation via `CommandRunner::run_privileged_tasks` (skipped when `dry_run = true`), exporting a restricted root-owned Nix `PATH`. Nonce-delimited markers isolate failures per `PrivilegedTask` (keeping fail-fast semantics inside a single task's command list while preventing one module failure from aborting unrelated modules):
   - **GUI:** Uses `PrivilegeEscalator::Polkit` on Linux (deterministically preferring SUID-free systemd `run0` when systemd PID 1 is running, else setuid-root `pkexec`) and `PrivilegeEscalator::Osascript` on macOS (`--privileged` single SecurityAgent prompt).
   - **CLI:** Defaults to `--elevator auto` (direct `sh` when UID `0`; on Linux graphical sessions: `run0` -> setuid-root `pkexec` -> `sudo`; on Linux headless sessions: `sudo` -> `run0` -> setuid-root `pkexec`; on macOS: `sudo` -> `osascript`). Interactive `sudo` inherits TTY stdin/stderr; non-TTY/`--json` uses `sudo -n`. `pkexec` must be setuid root (`uid == 0 && mode & 0o4000 != 0`) when not already running as root.

## Packaging (`flake.nix`, `.github/workflows/release.yml`, `packaging/`)

- **Nix Flake (`flake.nix`):**
  - `supportedSystems` filtered by `nixpkgs.lib.systems.flakeExposed`: `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` on `nixos-unstable` (plus `x86_64-darwin` automatically via `overlays.default` or `--override-input` with `nixpkgs-26.05-darwin`).
  - `packages.default` / `packages.bit-janitor`: Full binary (`gui` + CLI). On Linux: Freedesktop `.desktop`, SVG icon, and `LD_LIBRARY_PATH` wrapper. On macOS: `BitJanitor.app` bundle (`Contents/MacOS/bit-janitor`, `Info.plist`, `BitJanitor.icns`) + `$out/bin/bit-janitor` symlink.
  - `packages.cli` / `packages.bit-janitor-cli`: Headless CLI binary built with `--no-default-features`.
  - `overlays.default` / `overlays.bit-janitor`: Adds `bit-janitor` and `bit-janitor-cli` to `pkgs`.
  - `nixosModules.default` & `darwinModules.default`: Declare `programs.bit-janitor.{enable, headless, package}` (`nixosModules` also defaults `security.polkit.enable = true` for GUI installs).
  - `devShells.default`: Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and Linux GUI build/runtime libraries when on Linux.
  - `checks`: `fmt`, `clippy`, `flake-outputs`, `default`, and `cli`.
- **Cross-Platform Releases & Packaging:**
  - `assets/bit-janitor.desktop` + `assets/bit-janitor.svg`: Freedesktop desktop entry and icon.
  - `packaging/macos/`: `Info.plist` and `make-icns.sh` for `.app` assembly.
  - `packaging/homebrew/`: Homebrew Formula (`bit-janitor-cli.rb`) and Cask (`bit-janitor.rb`).
  - `.github/workflows/release.yml`: Linux `x86_64` / `aarch64` GUI (`glibc <= 2.35`) and static `*-linux-musl` CLI tarballs, plus macOS `aarch64` / `x86_64` `BitJanitor.app` `.zip` archives and headless CLI tarballs.
  - `packaging/aur/` & `packaging/rpm/bit-janitor.spec`: Arch Linux AUR and Fedora/openSUSE RPM specs.
  - **No Flatpak:** Flatpak is intentionally avoided due to direct host path, socket, and privilege escalation requirements incompatible with Flatpak sandboxing.
