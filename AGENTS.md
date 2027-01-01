# AGENTS.md

## Project Overview

**BitJanitor (`bit-janitor`)** is an open-source (MIT) Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS, written 100% in Rust with an Iced GUI and a built-in `clap` CLI.

- **Structure:** Single Cargo crate at the repository root (approved in [ADR-0001](./docs/adr/0001-initial-architecture.md); cross-distro extensions in [ADR-0002](./docs/adr/0002-cross-distro-linux-and-privilege-escalation.md); macOS support in [ADR-0003](./docs/adr/0003-macos-support-and-cross-platform-privileges.md); capability-aware multi-OS registry and resilient batching in [ADR-0004](./docs/adr/0004-multi-os-module-registry-and-resilient-batching.md); systemd `run0` and setuid `pkexec` validation in [ADR-0005](./docs/adr/0005-systemd-run0-privilege-escalation.md); strictly read-only disk analyzer in [ADR-0006](./docs/adr/0006-disk-analyzer.md); cross-platform unattended scheduled clean engine in [ADR-0007](./docs/adr/0007-cross-platform-scheduled-clean.md); basic and advanced clean pages and the GUI visual system in [ADR-0008](./docs/adr/0008-clean-tiers-and-capsule-ui.md)) with strict internal module boundaries:
  - `src/core/` — Core cleaning engine (`HostCapabilities`, `CleanerModule`, `CommandRunner`, safety guards, modular cleaners, and unattended `schedule/` engine) and `src/core/analyzer/` (strictly read-only disk space analyzer engine, arena tree, dual metrics, and observational insights), decoupled from UI and CLI.
  - `src/cli/` — `clap` CLI frontend (`modules`, `scan`, `clean`, `analyze`, `schedule`, `--elevator auto|run0|pkexec|osascript|sudo`, `--include-*` opt-in flags) and JSON/human output formatters.
  - `src/gui/` — Iced 0.14 GUI frontend gated behind the `gui` Cargo feature (`default = ["gui"]`).
  - `nix/` — Flake module-evaluation check helpers imported by `flake.nix`.
  - `packaging/` — Cross-platform packaging definitions (`aur/`, `rpm/`, `macos/`, `homebrew/`).
  - `tests/` — Single-binary test suites using `tempfile` and `MockCommandRunner`: `tests/integration/` (end-to-end platform workflows) and `tests/characterization/` (behavior-locking regression suite).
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
   - Always update relevant documentation (`README.md`, `AGENTS.md`, `CONTRIBUTING.md`, `docs/architecture.md`, or `docs/adr/`) whenever code changes affect architecture, behavior, commands, or structure.
   - Whenever you notice any documentation that is outdated, inaccurate, or contradicts the current codebase—even outside the immediate task—update it (or flag it explicitly if it involves an architectural decision).

## Git Workflow, Versioning & Releases

- **Branch & PR Workflow:** Always create a dedicated branch from `main` following [Conventional Branch](https://conventionalbranch.org/) (`feature/<description>`, `bugfix/<description>` / `fix/<description>`, `hotfix/<description>`, `chore/<description>` — always use `feature/`, never `feat/`, lowercase with hyphens) and deliver every change via a Pull Request targeting `main` (squash-merged; see [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the full PR and release lifecycle).
- **No tool-generated branch names:** Pick the branch type from the work, never from the tool or agent doing it. If your tooling starts you on a branch such as `claude/<id>` or `codex/<id>`, create a conventional branch before the first push and open the PR from it. Conventional Branch 1.1.0 allows agent prefixes, but this project does not use them. Renaming the head branch of an open PR closes that PR, so get the name right first.
- **Only exception:** `release-please--branches--main--components--bit-janitor`. Its name is hardcoded in `release-please`, which also uses it to recognize the merged Release PR. Never rename it: the release would not be created.
- **Conventional Commits:** All commits and PR titles must strictly follow [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) (`<type>[optional scope]: <description>` — `feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `ci:`, `test:`, or `feat!:` / `BREAKING CHANGE:`). Scope when helpful (e.g., `feat(core): ...`, `feat(gui): ...`). Because `main` uses squash merge, the PR title drives `release-please`.
- **Automated Release Consolidation:** Merging PRs to `main` opens or updates the `release-please` Release PR (`chore(main): release X.Y.Z`); changes are consolidated into a versioned release (tag, GitHub Release, and binary artifacts) only when that Release PR is merged. Agents and developers must **never** manually edit `version` fields in manifests (`Cargo.toml`, `flake.nix`, `packaging/*`) or manually edit `CHANGELOG.md` (`release-please-config.json`, `.release-please-manifest.json`, `.github/workflows/release.yml`).
- Keep commit messages in English, imperative mood, concise subject line (< 72 chars).
- Never commit secrets, `.env` files, or local scratch artifacts. Keep `Cargo.lock` and `flake.lock` tracked.

## Boundaries (Do Not)

- Never commit or push directly to `main`—always work on a separate Conventional Branch (`feature/`, `bugfix/`, `hotfix/`, `chore/`) and merge via a Pull Request.
- Never run the GUI as root, delete files directly inside `/nix/store` or `/var/lib/{rpm,dnf,pacman,flatpak}` or `/var/cache/pacman/pkg`, or perform blanket deletion of `~/Library/Caches/*` or `~/Library/Logs/*`.
- Keep the Disk Analyzer (`src/core/analyzer/`, `bit-janitor analyze`, `src/gui/views/analyzer/`) strictly read-only: never delete/modify/move files, never invoke cleaners or add delete controls, and never emit copy suggesting or advising file deletion.
- Do not modify files outside the scope of the request (except for fixing outdated documentation under Documentation Hygiene).
- Do not disable lint rules or skip tests to make CI pass.
- Do not invent APIs, environment variables, or file paths—verify in the codebase first.
