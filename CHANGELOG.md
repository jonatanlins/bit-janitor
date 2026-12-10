# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Full macOS (`aarch64-darwin` and `x86_64-darwin`) support for both the Iced GUI and headless CLI (`--no-default-features`), documented in `docs/adr/0003-macos-support-and-cross-platform-privileges.md`:
  - 64-bit `libc::statfs` disk metrics querying `/System/Volumes/Data` (with `/` fallback) and conservative non-purgeable APFS capacity reporting.
  - Cross-platform `HostPlatform` privilege escalation: macOS GUI single-prompt SecurityAgent elevation via `osascript ... with administrator privileges` (strict POSIX + AppleScript quoting and root-owned Nix `PATH`), `--elevator osascript` CLI option, `sudo` default under `--elevator auto` on macOS, and Finder/Spotlight unprivileged `PATH` resolution.
  - macOS path safety guards (`/System`, `/System/Library`, `/System/Applications`, `/Library`, `/Applications`, `/Users`, `/Volumes`, `/private/*`, `/var/folders`, protected user folders like `~/Library` and `~/Documents`, plus case-insensitive APFS matching).
  - TCC-hygienic `nix_store` GC-root scanning (pruning top-level TCC-guarded `$HOME` directories and opaque `.app`/bundle trees, graceful `EPERM` warning aggregation, and `launchctl` daemon diagnostics).
  - `nix-darwin` support in `generations` (`/nix/var/nix/profiles/system` without requiring `switch-to-configuration` and `launchctl` daemon hints).
  - macOS `dev_caches` (`~/Library/Caches/{pip,uv,go-build,Yarn,pnpm}`, `~/Library/pnpm/store`, and macOS-only `~/Library/Caches/Homebrew`, skipping Linux `~/.cache/thumbnails`), `$TMPDIR` cleanup with Apple runtime entry exclusions (`com.apple.*`, `TemporaryItems`, `Cleanup At Startup`), and flat `~/.Trash` cleanup with actionable Full Disk Access `EPERM` reporting.
  - macOS packaging and automation: `flake.nix` Darwin outputs (`aarch64-darwin` `BitJanitor.app` bundle + `darwinModules.default`), `packaging/macos/{Info.plist,make-icns.sh}`, Homebrew Formula & Cask templates (`packaging/homebrew/`), and `macos-15` CI + macOS release workflows.
- Cross-distro Linux support across all 6 existing cleaner modules (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`) for Fedora, openSUSE Tumbleweed, Arch Linux, Ubuntu, and other distributions.
- Graceful Nix availability detection in `generations` and `nix_store` (reporting `available: false` with actionable `unavailable_reason` when Nix or profiles are absent), standalone Nix / Home Manager discovery across standard profile `bin` directories, `--extra-experimental-features nix-command` support, and multi-user `nix-daemon` socket diagnostics.
- Full XDG and toolchain environment variable resolution in `ScanContext` and `dev_caches` (`$XDG_CACHE_HOME`, `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, `$CARGO_HOME`, `$GOPATH`, `$GOCACHE`, and `$NPM_CONFIG_CACHE` / `$npm_config_cache`) guarded by `safety::assert_safe_user_clean_dir`.
- CLI `--elevator <auto|pkexec|sudo>` flag (default `auto`), direct execution when running CLI as `root`, and structured `CleanerError::PrivilegeEscalationFailed` diagnostics for missing `pkexec` or missing Polkit authentication agents (documented in `docs/adr/0002-cross-distro-linux-and-privilege-escalation.md`).
- Non-NixOS distribution artifacts: `assets/bit-janitor.desktop`, glibc `2.35`-pinned `x86_64` / `aarch64` GUI release tarballs and static `*-linux-musl` CLI tarballs in `.github/workflows/release.yml`, Arch Linux AUR `PKGBUILD`s (`packaging/aur/`), and cross-distro Fedora COPR / openSUSE OBS RPM spec (`packaging/rpm/bit-janitor.spec`).
- Initial `bit-janitor` crate with decoupled core engine (`src/core/`), `clap` CLI (`src/cli/`), and Iced 0.14 GUI (`src/gui/`).
- Six cleaning modules: `generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, and `trash` (`$XDG_DATA_HOME/Trash` / `~/.local/share/Trash`).
- Yarn Classic and Yarn Berry global cache clearing (`dev_caches:yarn`) and XDG Base Directory resolution (`xdg_cache_home` / `xdg_data_home`) in `ScanContext`.
- Strict safety invariants: no root GUI execution, `/nix/store` deletion guard, single-batch Polkit (`pkexec`) escalation, and dry-run support.
- `flake.nix` exposing `packages.{default, bit-janitor, cli, bit-janitor-cli}`, `overlays.{default, bit-janitor}`, `nixosModules.{default, bit-janitor}`, `apps.*`, `devShells.default`, and `checks.*` (including `flake-outputs`).
- GitHub Actions CI (`ci.yml`) and tag-triggered release (`release.yml`) workflows.

### Changed

- Generalized NixOS-only user-facing copy and metadata in `src/cli/`, `src/gui/`, `Cargo.toml`, `flake.nix`, `README.md`, and `docs/architecture.md` while keeping the project Nix-first.
