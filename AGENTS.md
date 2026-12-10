# AGENTS.md

## Project Overview

**BitJanitor (`bit-janitor`)** is an open-source (MIT) Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS, written 100% in Rust with an Iced GUI and a built-in `clap` CLI.

- **Structure:** Single Cargo crate at the repository root (approved in [ADR-0001](./docs/adr/0001-initial-architecture.md); cross-distro extensions in [ADR-0002](./docs/adr/0002-cross-distro-linux-and-privilege-escalation.md); macOS support in [ADR-0003](./docs/adr/0003-macos-support-and-cross-platform-privileges.md); capability-aware multi-OS registry and resilient batching in [ADR-0004](./docs/adr/0004-multi-os-module-registry-and-resilient-batching.md)) with strict internal module boundaries:
  - `src/core/` — Core cleaning engine (`HostCapabilities`, `CleanerModule`, `CommandRunner`, safety guards, 16 cleaner modules), decoupled from UI and CLI.
  - `src/cli/` — `clap` CLI frontend (`modules`, `scan`, `clean`, `--elevator auto|pkexec|osascript|sudo`, `--include-*` opt-in flags) and JSON/human output formatters.
  - `src/gui/` — Iced 0.14 GUI frontend gated behind the `gui` Cargo feature (`default = ["gui"]`).
  - `packaging/` — Cross-platform packaging definitions (`aur/`, `rpm/`, `macos/`, `homebrew/`).
  - `tests/` — End-to-end integration tests using `tempfile` and `MockCommandRunner`.
- **Architecture:** Read [docs/architecture.md](./docs/architecture.md) and [docs/adr/](./docs/adr/) before making structural changes.

## Commands

Run all Cargo commands inside the Nix devShell so the pinned Rust toolchain and Wayland/X11 headers/libs are available:

```bash
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
nix build --no-link .#default .#cli
```

> **Note:** Nix flakes only evaluate git-tracked files. Stage new files (`git add`) before running flake checks or builds.

## Working Agreements

1. **Check ADRs first:** Never reverse a decision documented in `docs/adr/` without explicitly flagging it and drafting a superseding ADR.
2. **Small, verifiable steps:** Prefer minimal diffs. Run `cargo fmt`, `cargo clippy` (both `--all-features` and `--no-default-features`), and `cargo test` (both `--all-features` and `--no-default-features`) before concluding a task, and cite exact command results when reporting checks as passing.
3. **No silent fallbacks:** Fail loudly on invalid state or missing configuration instead of swallowing errors.
4. **Dependencies:** Do not add new third-party dependencies without justifying why the standard library or existing packages are insufficient.
5. **Documentation hygiene:**
   - Always update relevant documentation (`README.md`, `AGENTS.md`, `docs/architecture.md`, `docs/adr/`, or `CHANGELOG.md`) whenever code changes affect architecture, behavior, commands, or structure.
   - Whenever you notice any documentation that is outdated, inaccurate, or contradicts the current codebase—even outside the immediate task—update it (or flag it explicitly if it involves an architectural decision).

## Versioning & Commits

- **Conventional Commits:** All commits and PR titles must strictly follow **Conventional Commits** (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `ci:`, `test:`, or `feat!:` / `BREAKING CHANGE:`). Scope when helpful (e.g., `feat(core): ...`, `feat(gui): ...`).
- **Automated Releases:** Agents and developers must **never** manually edit `version` fields in manifests (`Cargo.toml`, `flake.nix`, `packaging/*`) or manually edit `CHANGELOG.md`; all version bumps, changelog updates, and Git tags are managed automatically by `release-please` (`release-please-config.json`, `.release-please-manifest.json`, `.github/workflows/release.yml`).
- Keep commit messages in English, imperative mood, concise subject line (< 72 chars).
- Never commit secrets, `.env` files, or local scratch artifacts. Keep `Cargo.lock` and `flake.lock` tracked.

## Boundaries (Do Not)

- Never run the GUI as root, delete files directly inside `/nix/store` or `/var/lib/{rpm,dnf,pacman,flatpak}` or `/var/cache/pacman/pkg`, or perform blanket deletion of `~/Library/Caches/*` or `~/Library/Logs/*`.
- Do not modify files outside the scope of the request (except for fixing outdated documentation under Documentation Hygiene).
- Do not disable lint rules or skip tests to make CI pass.
- Do not invent APIs, environment variables, or file paths—verify in the codebase first.
