# Contributing to BitJanitor

Thank you for helping improve `bit-janitor`!

## Development Environment

Enter the Nix development shell (or run commands via `nix develop`) to get the pinned Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and Iced/Wayland/X11 dependencies:

```bash
nix develop
```

## Project Structure & Guidelines

- **Core Decoupling:** Keep `src/core/` free of `clap`, `iced`, and `tokio`. All external command execution must go through the `CommandRunner` trait (`src/core/command.rs`) so modules stay 100% unit- and integration-testable with `MockCommandRunner`.
- **Safety First:** Never add direct filesystem deletion targeting `/nix/store`, `/nix/var/nix/profiles`, or `$HOME`. All GUI entrypoints must refuse to run as `root` and use Polkit (`pkexec`), and privileged operations must queue into `Engine::clean_all`'s single elevated batch (see ADR-0001 and ADR-0002).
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

## Commit Style & Versioning

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `ci:`, or `feat!:` / `BREAKING CHANGE:`) with concise imperative subjects (< 72 characters). Do not manually bump manifest versions or edit `CHANGELOG.md`; `release-please` automates semantic versioning, changelog generation, and release tagging from Conventional Commits merged to `main`.
