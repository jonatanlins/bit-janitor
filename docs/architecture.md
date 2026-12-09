# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`bit-janitor` is a single-crate Rust application (see [ADR-0001](./adr/0001-initial-architecture.md) and [ADR-0002](./adr/0002-cross-distro-linux-and-privilege-escalation.md)) providing both an Iced desktop GUI and a `clap` CLI for Nix-first disk cleaning and maintenance on NixOS and general Linux distributions (Fedora, openSUSE Tumbleweed, Arch Linux, Ubuntu, etc.).

## Module Boundaries

- **`src/core/` (`bit_janitor::core`)** — Pure domain engine, completely decoupled from `clap`, `iced`, and `tokio`:
  - `types.rs` / `error.rs`: `CleanerModule` trait, `ScanContext` (resolves `$XDG_CACHE_HOME`, `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, `$CARGO_HOME`, `$GOPATH`, `$GOCACHE`, and `$NPM_CONFIG_CACHE` / `$npm_config_cache` with safe fallbacks), `CleanContext`, `ScanReport`, `CleanReport`, `CleanerError` (including `PrivilegeEscalationFailed`).
  - `command.rs`: `CommandRunner` trait, `SystemCommandRunner` (`LC_ALL=C`, `PrivilegeEscalator` policy, `classify_pkexec_failure`, `resolve_nix_bin` checking `PATH` plus standard Nix profile bin dirs), `MockCommandRunner`.
  - `safety.rs` / `sys.rs` / `format.rs`: Direct-delete path guards (`assert_safe_direct_delete`, `assert_safe_user_clean_dir` protecting `/nix/store`, `/nix/var/nix/profiles`, system roots, `/root`, and `$HOME`), `libc` `geteuid`/`isatty`/`statvfs` wrappers, human byte formatting/parsing.
  - `modules/`: 6 independent `CleanerModule` implementations (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`). `generations` and `nix_store` detect Nix / profile presence and report `available: false` with a clear `unavailable_reason` on non-Nix hosts, while supporting standalone Nix and Home Manager (including `--extra-experimental-features nix-command` and multi-user `nix-daemon` socket diagnostics).
  - `Engine`: Coordinates `scan_all` and `clean_all`, batching privileged commands across modules into one elevated call.
- **`src/cli/` (`bit_janitor::cli`)** — `clap` command parsing (including `--elevator <auto|pkexec|sudo>`), interactive confirmation, human-readable summary tables (`— N/A` for unavailable modules), and `--json` output.
- **`src/gui/` (`bit_janitor::gui`, feature `gui`)** — Iced 0.14 dark-mode UI running async scan/clean tasks on `tokio::task::spawn_blocking`, with sidebar navigation, overview dashboard, per-category detail views, confirmation modal, and collapsible execution log drawer.
- **`src/main.rs`** — Entrypoint dispatching to CLI when subcommands/flags are given, or launching the Iced GUI when invoked with no arguments (refusing to launch GUI as root).

## Safety & Privilege Escalation Flow

1. **Non-root Execution:** The GUI and non-privileged scans/cleans always execute under the regular user UID (`geteuid() != 0`).
2. **Path Protection:** `safety::assert_safe_direct_delete` forbids direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, relative/traversal paths, and critical system roots (`/`, `/root`, `/tmp`, etc.). `safety::assert_safe_user_clean_dir` additionally forbids deleting `$HOME` itself when resolving cache environment variables in `dev_caches`.
3. **Single-Batch Escalation (ADR-0001 + ADR-0002):** During `Engine::clean_all`, modules needing root (`generations` system profiles/GC/boot refresh and `system_temp` journald vacuum) enqueue `PrivilegedTask` specs into a shared queue. Once user-level actions finish, `Engine` runs one `sh -eu -c ...` invocation via `CommandRunner::run_privileged_batch` (skipped when `dry_run = true`):
   - **GUI:** Always uses `PrivilegeEscalator::Pkexec` and returns structured Polkit diagnostics on missing `pkexec`, dismissal, or missing authentication agent.
   - **CLI:** Defaults to `--elevator auto` (direct `sh` when already UID `0`; `pkexec` when graphical display + `pkexec` exist; `sudo` when headless or `pkexec` is absent, inheriting TTY stdin/stderr interactively or using `sudo -n` under `--json`/non-TTY), with explicit `--elevator pkexec` and `--elevator sudo` overrides.

## Packaging (`flake.nix`, `.github/workflows/release.yml`, `packaging/`)

- **Nix Flake (`flake.nix`):**
  - `packages.default` / `packages.bit-janitor`: Full binary (`gui` + CLI), desktop entry, SVG icon, and `LD_LIBRARY_PATH` wrapper for Wayland/X11/OpenGL/Vulkan.
  - `packages.cli` / `packages.bit-janitor-cli`: Headless CLI binary built with `--no-default-features`.
  - `overlays.default` / `overlays.bit-janitor`: Adds `bit-janitor` and `bit-janitor-cli` to `pkgs`.
  - `nixosModules.default` / `nixosModules.bit-janitor`: Declares `programs.bit-janitor.{enable, headless, package}` and defaults `security.polkit.enable = true` for GUI installs.
  - `devShells.default`: Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and GUI build/runtime libraries.
  - `checks`: `fmt`, `clippy`, `flake-outputs`, `default`, and `cli`.
- **Non-NixOS Linux Releases & Packaging:**
  - `assets/bit-janitor.desktop` + `assets/bit-janitor.svg`: Shared Freedesktop desktop entry and icon.
  - `.github/workflows/release.yml`: Multi-arch (`x86_64`, `aarch64`) GUI+CLI tarballs built on `ubuntu-22.04` / `ubuntu-22.04-arm` (glibc `<= 2.35` checked) and 100% static headless CLI tarballs (`*-linux-musl`).
  - `packaging/aur/`: Arch Linux AUR `PKGBUILD`s for `bit-janitor` and `bit-janitor-cli`.
  - `packaging/rpm/bit-janitor.spec`: Portable RPM spec for Fedora COPR and openSUSE OBS (`--without gui` for `bit-janitor-cli`).
  - **No Flatpak:** Flatpak is intentionally avoided because host `/nix/store`, journald, container sockets, Polkit, and `$HOME` toolchain caches require unrestricted host access incompatible with Flatpak sandboxing.
