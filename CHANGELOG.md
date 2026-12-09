# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial `nix-cleaner` crate with decoupled core engine (`src/core/`), `clap` CLI (`src/cli/`), and Iced 0.14 GUI (`src/gui/`).
- Five cleaning modules: `generations`, `nix_store`, `containers`, `dev_caches`, and `system_temp`.
- Strict safety invariants: no root GUI execution, `/nix/store` deletion guard, single-batch Polkit (`pkexec`) escalation, and dry-run support.
- `flake.nix` exposing `packages.default`, `packages.cli`, `apps.*`, `devShells.default`, and `checks.*`.
- GitHub Actions CI (`ci.yml`) and tag-triggered release (`release.yml`) workflows.
