# ADR-0001: Single-Crate Architecture, Privilege Isolation, and Nix Flake Packaging

- **Status:** Accepted (Decision #3 and #4 amended by [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md), [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md), and [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md))
- **Date:** 2026-12-09

## Context

`bit-janitor` started from a monorepo template (`apps/`, `packages/`) designed for multi-service repositories. However, `bit-janitor` is a single native desktop/CLI utility written 100% in Rust for NixOS, distributing a unified binary that operates either as a graphical Iced application (when launched without arguments from a `.desktop` entry) or as a CLI tool (when invoked with subcommands/flags), plus a headless CLI build for servers.

We also need strict security and system-safety invariants because the tool interacts with NixOS system profiles, `/nix/store`, containers, developer caches, and systemd journals.

## Decision

1. **Single Cargo Crate at Repository Root:**
   - Adopt a single Cargo crate (`bit-janitor`) with `Cargo.toml`, `Cargo.lock`, `flake.nix`, and `flake.lock` at the repository root, superseding the unused `apps/` and `packages/` monorepo template directories.
   - Enforce clean internal module boundaries inside `src/`:
     - `src/core/` (re-exported via `src/lib.rs`): Pure core engine with zero dependencies on `clap`, `iced`, or `tokio`.
     - `src/cli/`: `clap`-based CLI frontend consuming `core`.
     - `src/gui/`: Iced 0.14 GUI frontend gated behind Cargo feature `gui` (`default = ["gui"]`).
     - `src/main.rs`: Dispatches to CLI when subcommands/flags are provided, or launches the Iced GUI when invoked with no arguments (if compiled with `gui`).

2. **Trait-Based Modules & CommandRunner Abstraction:**
   - Every cleaner implements `CleanerModule` (`scan`, `clean`, metadata, risk level, root requirement).
   - All external command execution goes through `CommandRunner` (`SystemCommandRunner` in production, `MockCommandRunner` in unit/integration tests) so core logic is fully testable without touching the host system.

3. **Safety & Privilege Escalation Invariants:**
   - **No Root GUI:** `main.rs` refuses to launch the Iced GUI if `geteuid() == 0`.
   - **Never Modify `/nix/store` Directly:** Direct deletion guards (`src/core/safety.rs`) reject `/nix/store` and `/nix/var/nix/profiles`. Store cleanup always delegates to official Nix tools (`nix-collect-garbage`, `nix-env --delete-generations`, `nix store optimise`).
   - **Single-Batch Polkit (`pkexec`) Escalation:** Privileged operations from all modules are queued during a clean run and executed in at most one `pkexec sh -eu -c ...` invocation per run. *(Extended in [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md) to allow CLI `--elevator <auto|pkexec|sudo>` while keeping GUI strictly on `pkexec`.)*
   - **Dry-Run First-Class:** Every cleaning action supports `dry_run = true`.

4. **Nix Flake Outputs:**
   - `packages.default`: Full GUI + CLI build with `.desktop` entry, SVG icon, and wrapped Wayland/X11/OpenGL/Vulkan `LD_LIBRARY_PATH`.
   - `packages.cli`: Headless build (`--no-default-features`) without GUI dependencies.
   - `devShells.default` & `checks`: Complete Rust + Iced/Wayland development shell and automated `fmt`, `clippy`, `default`, and `cli` flake checks.

## Alternatives Considered

- **Cargo workspace under `apps/` and `packages/`:** Adds boilerplate (`bit-janitor-core`, `bit-janitor-cli`, `bit-janitor-gui` workspace crates) when a single crate with feature flags (`gui`) and module boundaries achieves identical decoupling with simpler packaging in `rustPlatform.buildRustPackage`.
- **Running the entire application as root via `pkexec`:** Rejected because running GUI toolkits (Iced/Wayland/X11) as root widens the attack surface and breaks user Wayland/XDG sessions.

## Consequences

- **Positive:** Single binary installation for users, headless server builds via `--no-default-features`, fast offline tests with `MockCommandRunner`, and at most one Polkit prompt per clean run.
- **Negative / Trade-offs:** Root contains `Cargo.toml`, `Cargo.lock`, `flake.nix`, and `flake.lock`; developers must use `nix develop` (or matching Rust + Wayland/X11 system libs) to build the GUI target.
