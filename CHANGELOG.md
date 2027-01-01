# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.6.0](https://github.com/jonatanlins/bit-janitor/compare/v0.5.0...v0.6.0) (2027-01-01)


### Features

* **gui:** split cleaning into basic and advanced pages ([#23](https://github.com/jonatanlins/bit-janitor/issues/23)) ([b515f30](https://github.com/jonatanlins/bit-janitor/commit/b515f3043269ae10a2691eed8f63b0f8a7a09a2a))
* **nix:** include the commit in the package version ([#25](https://github.com/jonatanlins/bit-janitor/issues/25)) ([a8e98d8](https://github.com/jonatanlins/bit-janitor/commit/a8e98d86bd37a5a1bb40be71d9641807a5e7393b))


### Bug Fixes

* **release:** build Apple Silicon archives in a single macOS job ([#26](https://github.com/jonatanlins/bit-janitor/issues/26)) ([80bd5a2](https://github.com/jonatanlins/bit-janitor/commit/80bd5a21bc4af9a0a2c5425306ce3c542c4fac21))

## [0.5.0](https://github.com/jonatanlins/bit-janitor/compare/v0.4.0...v0.5.0) (2026-12-31)


### Features

* add cross-platform scheduled clean ([#18](https://github.com/jonatanlins/bit-janitor/issues/18)) ([79655df](https://github.com/jonatanlins/bit-janitor/commit/79655df4b095d98cd545cc9b1d37394487affb77))
* add strictly read-only disk analyzer for core, CLI, and GUI ([#17](https://github.com/jonatanlins/bit-janitor/issues/17)) ([439f1bc](https://github.com/jonatanlins/bit-janitor/commit/439f1bcd9866a79eca6eb19a51f4e96d7c8ba4f1))


### Bug Fixes

* keep fresh temp files and clean past undeletable entries ([#20](https://github.com/jonatanlins/bit-janitor/issues/20)) ([33eaef2](https://github.com/jonatanlins/bit-janitor/commit/33eaef2fc480834d93eea4af2389d669cabd2f3a))
* measure cache sizes by reclaimable disk space ([#21](https://github.com/jonatanlins/bit-janitor/issues/21)) ([345151b](https://github.com/jonatanlins/bit-janitor/commit/345151b05b8ce65e2cfbe3418c8cd4ef1dc2e3d5))
* **release:** publish draft releases after uploading assets ([#19](https://github.com/jonatanlins/bit-janitor/issues/19)) ([351a2f8](https://github.com/jonatanlins/bit-janitor/commit/351a2f88e5b73698d0cb79324e4d6f0274a66e2d))
* resolve codebase audit bugs, cleanups, and CI hardening ([#13](https://github.com/jonatanlins/bit-janitor/issues/13)) ([55e9fff](https://github.com/jonatanlins/bit-janitor/commit/55e9fff466b66cb116dd08fde50330a205a88611))

## [0.4.0](https://github.com/jonatanlins/bit-janitor/compare/v0.3.0...v0.4.0) (2026-12-27)


### Features

* **core:** support systemd run0 and validate setuid pkexec ([#8](https://github.com/jonatanlins/bit-janitor/issues/8)) ([ca8d49c](https://github.com/jonatanlins/bit-janitor/commit/ca8d49cf33822a60bc886ada0b75a7d948011595))


### Bug Fixes

* **gui:** bundle static IBM Plex fonts to fix missing-glyph rectangles ([#10](https://github.com/jonatanlins/bit-janitor/issues/10)) ([ce060d4](https://github.com/jonatanlins/bit-janitor/commit/ce060d4d96644c40b9b94036d50cabdaf2a52e7f))
* **gui:** cancel active scans and avoid tokio shutdown freeze on close ([#7](https://github.com/jonatanlins/bit-janitor/issues/7)) ([861bf4c](https://github.com/jonatanlins/bit-janitor/commit/861bf4c46148bc361b0113289d806686bad648ab))
* harden safety guards, error isolation, and module reliability ([#9](https://github.com/jonatanlins/bit-janitor/issues/9)) ([fc062ce](https://github.com/jonatanlins/bit-janitor/commit/fc062ce8e45414970c8d4720e6510f977cf17494))
* **release:** fix desktop entry validation and release tag format ([#4](https://github.com/jonatanlins/bit-janitor/issues/4)) ([71b989d](https://github.com/jonatanlins/bit-janitor/commit/71b989d2a831ffdcd0a4c494c08c3475fa3d6891))

## [0.3.0](https://github.com/jonatanlins/bit-janitor/compare/bit-janitor-v0.2.0...bit-janitor-v0.3.0) (2026-12-18)


### Features

* **gui:** redesign desktop UI with Midnight Utility system ([#2](https://github.com/jonatanlins/bit-janitor/issues/2)) ([b13de86](https://github.com/jonatanlins/bit-janitor/commit/b13de8684e3479cc1c67b7d6d23e3a7598daaa5f))

## [0.2.0](https://github.com/jonatanlins/bit-janitor/compare/bit-janitor-v0.1.0...bit-janitor-v0.2.0) (2026-12-17)


### Features

* add macOS (aarch64-darwin and x86_64-darwin) support ([b1df176](https://github.com/jonatanlins/bit-janitor/commit/b1df176745a121303cc5f95d18e54d64b1d41e33))
* add multi-OS capability registry and native OS cleaners ([ead69c9](https://github.com/jonatanlins/bit-janitor/commit/ead69c982dc8e84a9eb2e621c3d9986db74df3c0))
* add user trash cleaner module and yarn cache target ([c883415](https://github.com/jonatanlins/bit-janitor/commit/c8834152d80f8358691c2c06496a3cbf6bd73adf))
* **ci:** add automated semantic versioning with release-please ([4318d44](https://github.com/jonatanlins/bit-janitor/commit/4318d447e09b02fbaab8db43fc6279f40515e6cf))
* **core,cli,gui:** support non-NixOS Linux, env vars, and CLI --elevator ([b5fdec6](https://github.com/jonatanlins/bit-janitor/commit/b5fdec6c6f0aedc1a434311e2e57198932969e92))
* initial implementation of nix-cleaner ([41d08de](https://github.com/jonatanlins/bit-janitor/commit/41d08de52e15368f87f1796f429ee9cb7ff3464f))
* **nix:** add flake overlays, NixOS module, and named package outputs ([43a8dcb](https://github.com/jonatanlins/bit-janitor/commit/43a8dcbeb347b946f19592ebb92175738c6955b1))

## [Unreleased]

### Added

- Multi-OS native cleaning engine and capability-aware dynamic registry, documented in `docs/adr/0004-multi-os-module-registry-and-resilient-batching.md`:
  - `HostCapabilities` detector (`src/core/platform.rs`) combining compile-time `HostPlatform`, `/etc/os-release` classification (`LinuxDistro`), `CommandRunner::command_exists`, and `CapabilityProbePaths`; `Engine::default_modules()` / `Engine::for_capabilities()` registers only platform- and distro-relevant modules, while `Engine::all_modules()` exposes all 16 built-in modules.
  - **Fedora (`fedora_dnf`):** DNF4 (`/var/cache/dnf`) and Fedora 41+ DNF5 (`/var/cache/libdnf5`) cache clearing, opt-in `autoremove` (`Caution`, `--include-autoremove`), and immutable Silverblue/Kinoite `rpm-ostree cleanup` protecting booted/pinned/staged deployments (opt-in `--include-ostree-rollback`).
  - **Arch Linux (`arch_pacman`):** Safe Pacman cache pruning via `paccache -r` (`--keep >= 1`, never wiping `/var/cache/pacman/pkg`), opt-in orphan package removal (`pacman -Rns`, `--include-orphans`), and `yay`/`paru` AUR build cache cleanup preserving `vcs.json` and `devel.toml`.
  - **openSUSE Tumbleweed (`opensuse_zypper`, `snapper`):** `zypper clean --all`, `zypper purge-kernels`, and Btrfs Snapper cleanup (`snapper --utc --csvout` + `btrfs subvolume get-default /`) protecting `#0`, active, default, `important=yes`, and atomic pre/post snapshot pairs with explicit snapshot ID deletion (`snapper -c <cfg> delete --sync <id>...`).
  - **Cross-distro Linux (`flatpak`, `coredumps`):** Unused `--user` and `--system` Flatpak runtime removal (`flatpak uninstall --unused --noninteractive`) and systemd coredump cleanup (`/var/lib/systemd/coredump` + `coredumpctl` fallback).
  - **macOS Native (`homebrew`, `xcode`, `apfs_snapshots`, `macos_caches`):** Dedicated Homebrew cleaner (`brew cleanup -s` + `~/Library/Caches/Homebrew`, graduated out of `dev_caches`), Xcode (`DerivedData`, opt-in `Archives` via `--include-xcode-archives`, unavailable simulators via `xcrun simctl delete unavailable`), strict APFS local Time Machine snapshot purging (`tmutil`, ignoring `com.apple.os.update-*`, opt-in `--include-apfs-snapshots`), and compile-time allowlisted app/browser/log caches (explicitly forbidding blanket `~/Library/Caches/*` and `~/Library/Logs/*` deletion).
  - Task-scoped resilient single-prompt privileged batching (`CommandRunner::run_privileged_tasks`) using nonce-delimited markers (`set -u`) so independent module tasks are isolated cleanly without breaking the single authentication prompt.
  - Expanded path safety guards in `src/core/safety.rs` protecting distro package databases (`/var/lib/{rpm,dnf,pacman,flatpak}`, `/var/cache/pacman/pkg`), cache roots (`/var/cache/{dnf,libdnf5,zypp}`), and `~/Library/{Logs,Developer,Developer/Xcode}`.
  - CLI `bit-janitor modules [--all] [--json]`, `scan --all-modules`, and `--include-{autoremove,orphans,xcode-archives,apfs-snapshots,ostree-rollback}` flags; dynamic GUI metadata (`short_name`, `ModuleCategory` badges, `RetentionMode` controls + `MIN AGE` presets, warning banners, and dynamic Caution confirmation notices).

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
