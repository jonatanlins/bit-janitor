# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`nix-cleaner` is a single-crate Rust application (see [ADR-0001](./adr/0001-initial-architecture.md)) providing both an Iced desktop GUI and a `clap` CLI for NixOS disk cleaning and maintenance.

## Module Boundaries

- **`src/core/` (`nix_cleaner::core`)** — Pure domain engine, completely decoupled from `clap`, `iced`, and `tokio`:
  - `types.rs` / `error.rs`: `CleanerModule` trait, `ScanContext`, `CleanContext`, `ScanReport`, `CleanReport`, `CleanerError`.
  - `command.rs`: `CommandRunner` trait, `SystemCommandRunner` (`LC_ALL=C` + single-batch `pkexec`), `MockCommandRunner`.
  - `safety.rs` / `sys.rs` / `format.rs`: Direct-delete path guards, `libc` `geteuid`/`statvfs` wrappers, human byte formatting/parsing.
  - `modules/`: 6 independent `CleanerModule` implementations (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`).
  - `Engine`: Coordinates `scan_all` and `clean_all`, batching privileged commands across modules into one `pkexec` call.
- **`src/cli/` (`nix_cleaner::cli`)** — `clap` command parsing, interactive confirmation, human-readable summary tables, and `--json` output.
- **`src/gui/` (`nix_cleaner::gui`, feature `gui`)** — Iced 0.14 dark-mode UI running async scan/clean tasks on `tokio::task::spawn_blocking`, with sidebar navigation, overview dashboard, per-category detail views, confirmation modal, and collapsible execution log drawer.
- **`src/main.rs`** — Entrypoint dispatching to CLI when subcommands/flags are given, or launching the Iced GUI when invoked with no arguments (refusing to launch GUI as root).

## Safety & Privilege Escalation Flow

1. **Non-root Execution:** The GUI and non-privileged scans/cleans always execute under the regular user UID (`geteuid() != 0`).
2. **Path Protection:** `safety::assert_safe_direct_delete` forbids direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, relative/traversal paths, and critical system roots.
3. **Single-Batch Polkit (`pkexec`):** During `Engine::clean_all`, modules needing root (`generations` system profiles/GC/boot refresh and `system_temp` journald vacuum) enqueue `PrivilegedTask` specs into a shared queue. Once user-level actions finish, `Engine` runs one `pkexec sh -eu -c ...` invocation via `CommandRunner::run_privileged_batch` (skipped when `dry_run = true`).

## Packaging (`flake.nix`)

- `packages.default` / `packages.nix-cleaner`: Full binary (`gui` + CLI), desktop entry, SVG icon, and `LD_LIBRARY_PATH` wrapper for Wayland/X11/OpenGL/Vulkan.
- `packages.cli` / `packages.nix-cleaner-cli`: Headless CLI binary built with `--no-default-features`.
- `overlays.default` / `overlays.nix-cleaner`: Adds `nix-cleaner` and `nix-cleaner-cli` to `pkgs`.
- `nixosModules.default` / `nixosModules.nix-cleaner`: Declares `programs.nix-cleaner.{enable, headless, package}` and defaults `security.polkit.enable = true` for GUI installs.
- `devShells.default`: Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and GUI build/runtime libraries.
- `checks`: `fmt`, `clippy`, `flake-outputs`, `default`, and `cli`.
