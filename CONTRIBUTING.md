# Contributing to Nix Cleaner

Thank you for helping improve `nix-cleaner`!

## Development Environment

Enter the Nix development shell (or run commands via `nix develop`) to get the pinned Rust toolchain, `rust-analyzer`, `clippy`, `rustfmt`, `cargo-nextest`, and Iced/Wayland/X11 dependencies:

```bash
nix develop path:.
```

## Project Structure & Guidelines

- **Core Decoupling:** Keep `src/core/` free of `clap`, `iced`, and `tokio`. All external command execution must go through the `CommandRunner` trait (`src/core/command.rs`) so modules stay 100% unit- and integration-testable with `MockCommandRunner`.
- **Safety First:** Never add direct filesystem deletion targeting `/nix/store` or `/nix/var/nix/profiles`. All GUI entrypoints must refuse to run as `root`, and privileged operations must queue into `Engine::clean_all`'s single `pkexec` batch.
- **English Only:** All code, comments, UI copy, CLI output, and documentation must be written in English.

## Verification Checklist

Before opening a pull request, verify every check passes cleanly:

```bash
nix develop path:. --command cargo fmt --all -- --check
nix develop path:. --command cargo clippy --all-targets --all-features -- -D warnings
nix develop path:. --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop path:. --command cargo test --all-features
nix develop path:. --command cargo test --no-default-features
nix flake check path:. --print-build-logs
```

## Commit Style

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`) with concise imperative subjects (< 72 characters).
