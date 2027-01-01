# Contributing to BitJanitor

Thank you for helping improve `bit-janitor`!

## Development Setup

Enter the Nix dev shell to get the pinned Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and Linux GUI dependencies:

```sh
nix develop
```

## Guidelines

- **Core decoupling:** Keep `src/core/` free of `clap`, `iced`, and `tokio`. Route external commands through `CommandRunner` (`src/core/command/`) so modules stay testable with `MockCommandRunner`.
- **Safety first:** Never delete directly inside `/nix/store`, `/nix/var/nix/profiles`, or `$HOME`. Refuse to run the GUI as `root`, use native escalation (Polkit `run0`/setuid `pkexec` on Linux, SecurityAgent `osascript` on macOS), queue root actions into `Engine::clean_all`'s single batch, keep the Disk Analyzer strictly read-only, and keep unattended scheduled runs strictly unprivileged (see [ADR-0001](./docs/adr/0001-initial-architecture.md)–[ADR-0007](./docs/adr/0007-cross-platform-scheduled-clean.md)).
- **English only:** Write all code, comments, UI copy, CLI output, and docs in English.

## Verification Checklist

Run these checks before opening a PR:

```sh
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
```

When refactoring production code, also run the complexity check configured in [`clippy.toml`](./clippy.toml):

```sh
nix develop --command cargo clippy --lib --bins --all-features -- \
  -W clippy::too_many_lines -W clippy::cognitive_complexity -D warnings
```

## Git Workflow & Releases

1. **Create a [Conventional Branch](https://conventionalbranch.org/) from `main`:**
   - `feature/<description>` (not `feat/`), `bugfix/<description>` / `fix/<description>`, `hotfix/<description>`, or `chore/<description>`.
   - Never commit or push directly to `main`, and don't create manual `release/` branches.
   - Don't use tool or agent names as the prefix (`claude/`, `codex/`, `copilot/`).
   - The only exception is the `release-please--branches--main--components--bit-janitor` branch. `release-please` has no option to change that name and needs it to create the release after the merge (see [googleapis/release-please#997](https://github.com/googleapis/release-please/issues/997)).
2. **Open a PR targeting `main`:**
   - Use [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) for commits and the PR title (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `ci:`, or `feat!:` / `BREAKING CHANGE:`).
   - Because `main` uses squash merge, the PR title drives `release-please`.
3. **Automated releases:**
   - Merging PRs to `main` triggers `.github/workflows/release.yml`, which opens or updates the `release-please` Release PR (`chore(main): release X.Y.Z`) updating `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, and `packaging/*`.
   - Merging that Release PR creates the Git tag and a draft GitHub Release, builds and uploads the binary artifacts, and then publishes the release (locking it as immutable).
   - Never bump versions or edit `CHANGELOG.md` manually.
