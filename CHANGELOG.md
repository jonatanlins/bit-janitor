# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial `nix-cleaner` crate with decoupled core engine (`src/core/`), `clap` CLI (`src/cli/`), and Iced 0.14 GUI (`src/gui/`).
- Six cleaning modules: `generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, and `trash` (`$XDG_DATA_HOME/Trash` / `~/.local/share/Trash`).
- Yarn Classic and Yarn Berry global cache clearing (`dev_caches:yarn`) and XDG Base Directory resolution (`xdg_cache_home` / `xdg_data_home`) in `ScanContext`.
- Strict safety invariants: no root GUI execution, `/nix/store` deletion guard, single-batch Polkit (`pkexec`) escalation, and dry-run support.
- `flake.nix` exposing `packages.{default, nix-cleaner, cli, nix-cleaner-cli}`, `overlays.{default, nix-cleaner}`, `nixosModules.{default, nix-cleaner}`, `apps.*`, `devShells.default`, and `checks.*` (including `flake-outputs`).
- GitHub Actions CI (`ci.yml`) and tag-triggered release (`release.yml`) workflows.
