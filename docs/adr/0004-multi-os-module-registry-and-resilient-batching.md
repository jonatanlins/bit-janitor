# ADR-0004: Multi-OS Capability-Aware Module Registry, Safety Criteria, and Resilient Privileged Batching

- **Status:** Accepted (extends [ADR-0001](./0001-initial-architecture.md), [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md), and [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md))
- **Date:** 2026-12-09

## Context

[ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md) and [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md) ported `bit-janitor`'s original 6 modules (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`) across NixOS, non-NixOS Linux distributions, and macOS. However, `Engine::default_modules()` registered every module unconditionally and `Engine::clean_all` ran a single global `sh -eu -c` script across all privileged commands:

1. **OS/distro relevance:** Showing Nix-specific modules (`generations`, `nix_store`) on hosts without Nix—or showing Linux package-manager modules (`fedora_dnf`, `arch_pacman`, `opensuse_zypper`, `snapper`, `flatpak`, `coredumps`) on macOS or vice versa—clutters CLI and GUI output with `N/A` noise once native OS cleaners are added.
2. **Safety invariants for native OS cleaners:** Native package managers, Btrfs snapshots (`snapper`), APFS Time Machine snapshots (`tmutil`), Xcode build artifacts, and macOS application caches have severe footguns if implemented via naive filesystem deletion (e.g., wiping `/var/cache/pacman/pkg`, splitting Snapper pre/post pairs, removing booted/pinned OSTree deployments, or blanket-deleting `~/Library/Caches/*`).
3. **Heterogeneous privileged batch resilience:** Under a single global `sh -eu -c` batch, an unexpected failure in one module's privileged command (for example `zypper` lock contention or a single snapshot deletion error) aborts the entire script, prevents subsequent independent modules from executing, and prevents `Engine::clean_all` from reporting per-module success vs failure accurately.
4. **Dynamic UI/CLI coupling:** `src/gui/views/sidebar.rs` hardcoded short labels for the original module IDs, `src/gui/views/detail.rs` hardcoded retention controls only for `generations`, and `src/gui/views/modal.rs` hardcoded container-volume caution copy.

## Decision

1. **OS/Distro Capability Detection & Dynamic Module Registry (`src/core/platform.rs`, `Engine::for_capabilities`):**
   - Introduce `HostCapabilities` combining compile-time `HostPlatform` (`cfg!(target_os)`), freedesktop `/etc/os-release` (fallback `/usr/lib/os-release`) parsing into `LinuxDistro` (`NixOs`, `Fedora`, `Arch`, `OpenSuse`, `DebianUbuntu`, `Other`), `CommandRunner::command_exists` probes, and path probes (`CapabilityProbePaths`), keeping detection 100% deterministic and offline-testable.
   - Refactor `Engine::default_modules()` to probe the host via `HostCapabilities::from_host_env` and delegate to `Engine::for_capabilities(&caps)`, registering only platform- and distro-relevant modules:
     - Always cross-platform: `containers`, `dev_caches`, `system_temp`, `trash`.
     - Nix (`caps.distro == Some(LinuxDistro::NixOs) || caps.has_nix`): `generations`, `nix_store`.
     - Linux cross-distro (`HostPlatform::Linux`): `flatpak` (when `has_flatpak`), `coredumps` (when `has_systemd_coredump`).
     - Fedora (`HostPlatform::Linux && (distro == Fedora || has_dnf || has_rpm_ostree)`): `fedora_dnf`.
     - Arch Linux (`HostPlatform::Linux && (distro == Arch || has_pacman)`): `arch_pacman`.
     - openSUSE (`HostPlatform::Linux && (distro == OpenSuse || has_zypper || has_snapper)`): `opensuse_zypper` (when `distro == OpenSuse || has_zypper`), `snapper` (when `distro == OpenSuse || has_snapper`).
     - macOS (`HostPlatform::MacOs`): `homebrew` (when `has_homebrew`), `xcode` (when `has_xcode`), `apfs_snapshots` (when `has_tmutil`), `macos_caches` (always on macOS).
   - Provide `Engine::all_modules()` for inspection (`bit-janitor modules --all`, `bit-janitor scan --all-modules`) and hermetic full-catalog tests, and distinguish `"module `<id>` is not active on this host"` from `"unknown module `<id>`"` in `Engine::validate_module_filter`.
   - Graduate Homebrew cleanup out of `dev_caches` into the dedicated `homebrew` module (`brew cleanup -s` + `~/Library/Caches/Homebrew`) to avoid double counting.

2. **Safety Criteria for All Native Modules:**
   - **Official CLI Delegation:** Mutating system package stores, snapshots, or OS databases must delegate to official platform tools (`dnf`/`dnf5`/`rpm-ostree`, `paccache`/`pacman`, `zypper`, `snapper`, `flatpak`, `brew`, `xcrun simctl`, `tmutil`).
   - **Expanded Hard Path Guards (`src/core/safety.rs`):** Forbid direct deletion of `/var/cache`, `/var/lib/systemd`, `/var/cache/dnf`, `/var/cache/libdnf5`, `/var/cache/zypp`, prefixes `/var/lib/rpm`, `/var/lib/dnf`, `/var/lib/pacman`, `/var/cache/pacman/pkg`, `/var/lib/flatpak`, and user subdirectories `~/Library/Logs`, `~/Library/Developer`, `~/Library/Developer/Xcode` (in addition to existing `/nix/store`, SIP, and `$HOME` protections). Blanket deletion of `~/Library/Caches/*` or `~/Library/Logs/*` is explicitly forbidden; `macos_caches` uses a static, compile-time allowlist with symlink refusal on every root.
   - **Snapshot & Retention Protections:**
     - `arch_pacman` requires `paccache` for Pacman cache pruning (never wipes `/var/cache/pacman/pkg` if `paccache` is absent) and clamps `--keep` to `>= 1`.
     - `snapper` strictly protects `#0`, active subvolume, default subvolume (cross-checked against `btrfs subvolume get-default /` when available), and `userdata` containing `important=yes`; pairs `pre`/`post` snapshots as atomic units; requires explicit snapshot IDs (`snapper -c <cfg> delete --sync <id>...`, never range syntax `a-b`); clamps `--keep` to `>= 1`; and skips snapshots with unparseable dates when `--days` is active.
     - `fedora_dnf` protects booted, pinned, and staged `rpm-ostree` deployments when inspecting `--rollback`.
     - `apfs_snapshots` matches strictly `com.apple.TimeMachine.<YYYY-MM-DD-HHMMSS>[.local]` and ignores system update snapshots (`com.apple.os.update-*`).
   - **Destructive Actions Strictly Opt-In (`RiskLevel::Caution`, `selected_by_default = false`):** `dnf autoremove`, `rpm-ostree cleanup --rollback`, `pacman -Rns` orphans, `Xcode Archives`, container volumes, and `tmutil deletelocalsnapshots` (marked `Moderate`, opt-in) are never enabled by default.
   - **Dry-Run & Offline Testability:** Every module supports `dry_run = true` with zero disk/DB mutation and zero privilege escalation, and is verified via `MockCommandRunner` + `tempfile`.

3. **Task-Scoped Resilient Privileged Batching (`CommandRunner::run_privileged_tasks`):**
   - Preserve the ADR-0001/0002/0003 single-prompt guarantee: all root-required `PrivilegedTask`s execute in at most **one** elevated `pkexec` / `osascript` / `sudo` / `sh` invocation per `Engine::clean_all` run.
   - Replace the single global `set -eu` across heterogeneous tasks with `set -u` plus nonce-delimited per-task execution (`__BJ_<nonce>_<idx>_START__` / `__BJ_<nonce>_<idx>_END__:<rc>`).
   - Within a single `PrivilegedTask`, commands still execute fail-fast (`if [ "$__bj_rc" -eq 0 ]`), so dependent follow-ups (e.g., `switch-to-configuration boot` after `nix-env --delete-generations`) do not run if an earlier command in the same task failed.
   - Across independent `PrivilegedTask`s, failures are isolated so unaffected modules retain `ActionStatus::Cleaned` and their reclaimed byte counts while failing tasks report `ActionStatus::Failed` with exact exit status and stderr/stdout diagnostics.
   - Missing start/end markers fail loudly with `exit_code = -1` (no silent fallback to success). Elevation/auth errors (`PrivilegeEscalationFailed`) still fail the entire batch and mark all queued actions failed.

4. **Product Identity, CLI & Dynamic GUI Metadata:**
   - Keep the `bit-janitor` product and binary name (already generalized across NixOS, Linux, and macOS). Keep the tool Nix-first when Nix is installed while tailoring defaults cleanly on non-Nix systems.
   - Extend `CleanerModule` and `ScanReport` with `short_name()`, `ModuleCategory`, and `RetentionMode` metadata so CLI (`bit-janitor modules [--all] [--json]`, `scan --all-modules`, `--include-*` opt-in flags) and Iced GUI views (sidebar labels, category badges, retention controls, caution modal notices) work dynamically without hardcoded module ID lists.

## Alternatives Considered

- **Running one elevated prompt per module (`pkexec`/`osascript` per cleaner):** Rejected because it violates the core single-prompt UX invariant (causing 2-4 consecutive authentication dialogs on Fedora/openSUSE/NixOS systems).
- **Keeping a single global `set -eu` script across all modules:** Rejected because a non-zero exit in one package manager (e.g., DNF or Zypper lock error) would abort unrelated Snapper, coredump, or Nix tasks and misreport every queued task as failed.
- **Unregistering Nix modules completely vs marking `available: false`:** Registering modules via `HostCapabilities` keeps the UI clean on hosts where an OS family or Nix simply does not apply (no 10-card `N/A` wall), while `Engine::all_modules()` / `--all-modules` preserves full discoverability.

## Consequences

- **Positive:** Native, safety-audited cleaners for Fedora, Arch Linux, openSUSE Tumbleweed, cross-distro Linux, and macOS alongside NixOS/`nix-darwin`/Home Manager; single-prompt elevation with accurate per-module failure isolation; zero hardcoded module UI switch statements; zero new third-party dependencies.
- **Negative / Trade-offs:** `Engine::default_modules()` now inspects host capabilities, so hermetic tests that target foreign OSes must use `Engine::for_capabilities(...)` or `Engine::all_modules()`; privileged batch orchestration carries explicit marker framing (`__BJ_<nonce>_<idx>_START__`/`_END__`) that must be kept unit-tested against live `/bin/sh`.
