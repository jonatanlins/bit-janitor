# Architecture

> Keep this document concise so it fits comfortably in an AI context window. Update it when system boundaries, module responsibilities, or safety invariants change.

## Overview

`bit-janitor` is a single-crate Rust application (see [ADR-0001](./adr/0001-initial-architecture.md), [ADR-0002](./adr/0002-cross-distro-linux-and-privilege-escalation.md), and [ADR-0003](./adr/0003-macos-support-and-cross-platform-privileges.md)) providing both an Iced desktop GUI and a `clap` CLI for Nix-first disk cleaning and maintenance on NixOS, general Linux distributions, and macOS (`aarch64-darwin` and `x86_64-darwin`).

## Module Boundaries

- **`src/core/` (`bit_janitor::core`)** — Pure domain engine, completely decoupled from `clap`, `iced`, and `tokio`:
  - `types.rs` / `error.rs`: `CleanerModule` trait, `ScanContext` (carries `HostPlatform`, resolves `$XDG_CACHE_HOME`, `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, `$CARGO_HOME`, `$GOPATH`, `$GOCACHE`, `$NPM_CONFIG_CACHE` / `$npm_config_cache`, and macOS `$TMPDIR` with safe fallbacks; provides `for_home` and `for_macos_home` test constructors), `CleanContext`, `ScanReport`, `CleanReport`, `CleanerError` (including `PrivilegeEscalationFailed`).
  - `command.rs`: `HostPlatform`, `CommandRunner` trait, `SystemCommandRunner` (`LC_ALL=C`, `PrivilegeEscalator` policy, `classify_pkexec_failure`, `classify_osascript_failure`, `escape_applescript_string`, `build_osascript_privileged_script`, `resolve_nix_bin` checking `PATH` plus `/run/current-system/sw/bin` and standard Nix profile bin dirs, and unprivileged macOS Finder `PATH` fallbacks), `MockCommandRunner`.
  - `safety.rs` / `sys.rs` / `format.rs`: Direct-delete path guards (`assert_safe_direct_delete`, `assert_safe_user_clean_dir` protecting `/nix/store`, `/nix/var/nix/profiles`, Linux & macOS system/SIP/`/private/*` roots, `/root`, `$HOME`, and critical user directories like `~/Library` and `~/Documents`, with case-insensitive matching on macOS APFS), `libc` `geteuid`/`isatty`/`statvfs` (Linux)/`statfs` (macOS, `/System/Volumes/Data`, conservative non-purgeable space), human byte formatting/parsing.
  - `modules/`: 6 independent `CleanerModule` implementations (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`). `generations` and `nix_store` support NixOS, `nix-darwin`, Home Manager, and standalone Nix (`--extra-experimental-features nix-command`, `systemctl` vs `launchctl` socket diagnostics), reporting `available: false` when absent. `nix_store` prunes TCC-protected top-level `$HOME` directories and `.app`/opaque bundles on macOS; `dev_caches` covers `~/Library/Caches/*`, `~/Library/pnpm/store`, and `~/Library/Caches/Homebrew` while skipping Linux thumbnails on macOS; `system_temp` cleans `$TMPDIR` while skipping `journalctl` cleanly on macOS; `trash` supports both Freedesktop Trash (Linux) and flat `~/.Trash` (macOS, with Full Disk Access `EPERM` handling).
  - `Engine`: Coordinates `scan_all` and `clean_all`, batching privileged commands across modules into one elevated call.
- **`src/cli/` (`bit_janitor::cli`)** — `clap` command parsing (including `--elevator <auto|pkexec|osascript|sudo>`), interactive confirmation, human-readable summary tables (`— N/A` for unavailable modules), and `--json` output.
- **`src/gui/` (`bit_janitor::gui`, feature `gui`)** — Iced 0.14 dark-mode UI running async scan/clean tasks on `tokio::task::spawn_blocking`, with sidebar navigation, overview dashboard (`primary_disk_label`), per-category detail views, confirmation modal, and collapsible execution log drawer.
- **`src/main.rs`** — Entrypoint dispatching to CLI when subcommands/flags are given, or launching the Iced GUI when invoked with no arguments (refusing to launch GUI as root).

## Safety & Privilege Escalation Flow

1. **Non-root Execution:** The GUI and non-privileged scans/cleans always execute under the regular user UID (`geteuid() != 0`).
2. **Path Protection:** `safety::assert_safe_direct_delete` forbids direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, `/System/Library`, `/System/Applications`, relative/traversal paths, and critical root/system directories (`/`, `/root`, `/tmp`, `/System`, `/Library`, `/private/*`, etc.). `safety::assert_safe_user_clean_dir` additionally forbids deleting `$HOME` itself or protected top-level user directories (`~/Library`, `~/Library/Caches`, `~/Documents`, `~/Desktop`, `~/Downloads`, etc.).
3. **Single-Batch Escalation (ADR-0001 + ADR-0002 + ADR-0003):** During `Engine::clean_all`, modules needing root enqueue `PrivilegedTask` specs into a shared queue. Once user-level actions finish, `Engine` runs one elevated invocation via `CommandRunner::run_privileged_batch` (skipped when `dry_run = true`), exporting a restricted root-owned Nix `PATH` (`/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin`, never `/opt/homebrew/bin`):
   - **GUI:** Uses `PrivilegeEscalator::Pkexec` on Linux (Polkit diagnostics) and `PrivilegeEscalator::Osascript` on macOS (single SecurityAgent prompt via POSIX- + AppleScript-quoted `/bin/sh -eu -c`).
   - **CLI:** Defaults to `--elevator auto` (direct `sh` when UID `0`; on Linux, `pkexec` when graphical display + `pkexec` exist, else `sudo`; on macOS, `sudo` when available, else `osascript`), with explicit `pkexec`, `osascript`, and `sudo` overrides. Interactive `sudo` inherits TTY stdin/stderr; non-TTY/`--json` uses `sudo -n`.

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
