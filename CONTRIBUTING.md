# Contributing to BitJanitor

Thank you for helping improve `bit-janitor`!

## Development Environment

Enter the Nix development shell (or run commands via `nix develop`) to get the pinned Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and Iced/Wayland/X11 dependencies:

```bash
nix develop
```

## Project Structure & Guidelines

- **Core Decoupling:** Keep `src/core/` free of `clap`, `iced`, and `tokio`. All external command execution must go through the `CommandRunner` trait (`src/core/command.rs`) so modules stay 100% unit- and integration-testable with `MockCommandRunner`.
- **Safety First:** Never add direct filesystem deletion targeting `/nix/store`, `/nix/var/nix/profiles`, or `$HOME`. All GUI entrypoints must refuse to run as `root` and use native privilege escalation (Polkit `run0` / setuid-root `pkexec` on Linux, SecurityAgent `osascript` on macOS), and privileged operations must queue into `Engine::clean_all`'s single elevated batch (see ADR-0001 through ADR-0005).
- **English Only:** All code, comments, UI copy, CLI output, and documentation must be written in English.

## Verification Checklist

Before opening a pull request, verify every check passes cleanly:

```bash
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
```

## Git Workflow, Commits & Releases

Every change in this repository follows a branch → Pull Request → `release-please` lifecycle:

1. **Create a branch from `main` ([Conventional Branch 1.0.0](https://conventionalbranch.org/)):** Start every change on a dedicated branch off `main` using lowercase letters, numbers, and hyphens (`<type>/<description>`):
   - `feature/<description>` — new features or enhancements (use `feature/`, not `feat/`).
   - `bugfix/<description>` (or `fix/<description>`) — bug fixes.
   - `hotfix/<description>` — urgent production fixes.
   - `chore/<description>` — maintenance, refactoring, CI, dependencies, and documentation.
   - *(Do not create manual `release/` branches; `release-please` manages its own release branch automatically.)*
   - Do not commit or push directly to `main`.
2. **Open a Pull Request to `main`:** Ensure the verification checklist above passes locally and CI (`.github/workflows/ci.yml`) is green. Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) (`<type>[optional scope]: <description>`) for **all commit messages and PR titles** (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `ci:`, or `feat!:` / `BREAKING CHANGE:`, concise English imperative subject < 72 characters). Because `main` uses **squash merge**, the PR title becomes the commit message on `main` that `release-please` parses to determine semantic version bumps and changelog entries.
3. **Accumulate in the Release PR:** Squash-merging PRs to `main` triggers `.github/workflows/release.yml`, which opens or updates a single automated `release-please` **Release PR** (`chore(main): release X.Y.Z`) bumping `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, `flake.nix`, and `packaging/*`. Multiple PRs can be merged to `main` and accumulate in that Release PR before cutting a release.
4. **Consolidate & publish:** Changes are finalized into a versioned release only when the `release-please` Release PR is merged to `main`, which creates the `vX.Y.Z` Git tag, GitHub Release, and Linux/macOS binary artifacts.

Never manually bump version fields in manifests or edit `CHANGELOG.md`; `release-please` manages them automatically.
