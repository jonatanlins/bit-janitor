# ADR-0003: macOS Support, Cross-Platform Privilege Escalation, APFS Metrics, and Distribution

- **Status:** Accepted (amends Decision #3 and #4 of [ADR-0001](./0001-initial-architecture.md) and Decision #3 of [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md); extended by [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md))
- **Date:** 2026-12-09

## Context

[ADR-0001](./0001-initial-architecture.md) and [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md) targeted NixOS and general Linux distributions using Polkit (`pkexec`), Freedesktop XDG paths, `statvfs(2)`, and Wayland/X11 libraries. However, `bit-janitor`'s domain—Nix profiles (`nix-darwin`, Home Manager, standalone Nix), Docker/Podman containers, developer toolchain caches, temporary files, and user Trash—is equally relevant on macOS (`aarch64-darwin` and `x86_64-darwin`), and Iced 0.14 natively supports macOS via Metal/Cocoa.

Bringing `bit-janitor` cleanly to macOS introduces five platform constraints:
1. **`statvfs(2)` type width & APFS volume layout:** On macOS, `libc::statvfs` exposes 32-bit `fsblkcnt_t` (`u32`), breaking builds that assume `u64` and truncating volumes above 16 TiB. Additionally, macOS boots from a sealed Signed System Volume (`/`) while user files, developer caches, and `/nix` storage capacity live on `/System/Volumes/Data`, and APFS purgeable snapshots/caches differ from `df` free blocks.
2. **No Polkit (`pkexec`) on macOS:** Graphical elevation on macOS uses Authorization Services / SecurityAgent (Touch ID, Apple Watch, or administrator password), while terminal sessions use `sudo`.
3. **TCC & SIP protections:** Recursive scans under `$HOME` touching `~/Desktop`, `~/Documents`, `~/Downloads`, `~/Pictures`, `~/Music`, `~/Movies`, `~/Library`, or `~/.Trash` trigger modal TCC privacy prompts or fail with `EPERM`, and APFS is case-insensitive by default.
4. **macOS toolchain & system paths:** Developer tools default to `~/Library/Caches/*` and `~/Library/pnpm/store`, Homebrew uses `~/Library/Caches/Homebrew`, Trash is a flat `~/.Trash` directory, temporary files include `$TMPDIR` (`/var/folders/...`), `nix-darwin` uses `/nix/var/nix/profiles/system` without `switch-to-configuration`, and `nix-daemon` is managed by `launchd`.
5. **macOS distribution & `nixpkgs` support:** GUI apps on macOS ship as `.app` bundles (`Info.plist`, `.icns`) and Homebrew Casks/Formulas; meanwhile `nixpkgs` 26.11+ (`nixos-unstable`) dropped `x86_64-darwin` flake evaluation while `nixpkgs-26.05-darwin` and Rust/Cargo continue supporting Intel Macs.

## Decision

1. **64-Bit `statfs(2)` and Conservative Non-Purgeable APFS Disk Usage:**
   - On macOS, `src/core/sys.rs` queries `libc::statfs` (`statfs$INODE64` on `x86_64-darwin`, native 64-bit `statfs` on `aarch64-darwin`), avoiding `statvfs`'s 32-bit `fsblkcnt_t` mismatch without adding Objective-C/CoreFoundation dependencies.
   - `sys::primary_disk_path()` queries `/System/Volumes/Data` (falling back to `/` if absent).
   - Reported space uses conservative POSIX/APFS non-purgeable capacity matching `df` rather than Finder's `NSURLVolumeAvailableCapacityForImportantUsageKey`, so local Time Machine snapshots and OS purgeable caches are never overstated as already-free space in a disk-cleaning tool.

2. **Cross-Platform Single-Batch Privilege Escalation (`HostPlatform` + `osascript` / `sudo`):**
   - Preserve the ADR-0001/ADR-0002 invariants: the GUI refuses UID `0`, dry-run never escalates, and all root-required tasks execute in at most **one** elevated batch per clean run with **zero** silent mid-flight fallbacks.
   - **GUI:** Linux strictly uses `PrivilegeEscalator::Pkexec`; macOS strictly uses `PrivilegeEscalator::Osascript` (`osascript -e 'do shell script "..." with prompt "..." with administrator privileges without altering line endings'`), invoking a single native macOS SecurityAgent prompt (supporting Touch ID / password).
   - **CLI:** `--elevator <auto|pkexec|osascript|sudo>` defaults to `DirectRoot` if UID `0`, then `Sudo` on macOS (falling back to `Osascript` only if `sudo` is missing) and `Pkexec`/`Sudo` on Linux as defined in ADR-0002. Explicit cross-OS mismatches (`--elevator pkexec` on macOS or `--elevator osascript` on Linux) fail loudly with actionable hints.
   - **Quoting & Root `PATH` Security Invariants:** Commands are POSIX-quoted inside `/bin/sh -eu -c ...` via `shell_quote`, then control-character-validated and escaped via `escape_applescript_string` (rejecting `\0` and unsafe control bytes). Elevated scripts append only root-owned Nix directories (`/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin`) to `PATH` and **never** include user-writable directories such as `/opt/homebrew/bin`.
   - **Why `osascript` now vs. `SMAppService` helper:** `osascript` requires zero persistent root daemons and works identically for unsigned/ad-hoc `.app` bundles, Nix builds, and Homebrew installs without requiring a paid Apple Developer ID signing certificate. If `bit-janitor` later ships a notarized Developer ID `.app`, `EffectiveEscalator` provides a clean seam to swap in an `SMAppService` privileged XPC helper without changing core modules or UI code.

3. **macOS Path Safety, TCC/SIP Hygiene, and Cleaner Parity:**
   - `src/core/safety.rs` protects macOS system roots and canonical `/private/*` targets (`/System`, `/System/Library`, `/System/Applications`, `/System/Volumes`, `/System/Volumes/Data`, `/Library`, `/Applications`, `/Users`, `/Volumes`, `/cores`, `/opt`, `/private`, `/private/tmp`, `/private/var`, `/private/var/tmp`, `/private/var/folders`, `/private/etc`, `/var/folders`), prefix-guards SIP read-only `/System/Library` and `/System/Applications` (without blocking writable `/System/Volumes/Data/...`), enables ASCII case-insensitive protection checks on macOS APFS, and protects critical user subdirectories (`~/Library`, `~/Library/Caches`, `~/Library/Application Support`, `~/Library/Preferences`, `~/Desktop`, `~/Documents`, `~/Downloads`) against misconfigured cache env vars.
   - `ScanContext` carries `HostPlatform` (`for_home` defaults to `Linux`; `for_macos_home` targets `MacOs`) so both Linux and macOS cleaner behaviors are tested deterministically on any host CI runner.
   - `nix_store` prunes TCC-sensitive top-level `$HOME` directories (`Library`, `Desktop`, `Documents`, `Downloads`, `Movies`, `Music`, `Pictures`, `Public`, `Applications`, `.Trash`) at depth 1 and opaque bundles (`.app`, `.framework`, `.photoslibrary`, etc.) at any depth on macOS, aggregating any remaining `EPERM` errors into a single warning instead of failing.
   - `dev_caches` cleans `~/Library/Caches/{pip,uv,go-build,Yarn,pnpm,Homebrew}` and `~/Library/pnpm/store` alongside XDG paths (deduplicated canonically) while skipping Linux-only `~/.cache/thumbnails`.
   - `system_temp` skips `journalctl` cleanly on macOS (`requires_root = false`), validates `$TMPDIR` (`/var/folders/...`) via `assert_safe_user_clean_dir`, and protects `com.apple.*`, `launch-*`, `launchd-*`, `TemporaryItems`, and `Cleanup At Startup`.
   - `trash` inspects macOS's flat `~/.Trash` (ignoring `.DS_Store`/`.localized`, refusing symlinks) and returns `available: false` with an actionable Full Disk Access hint if TCC denies access (`EPERM`), rather than prompting Finder Apple Events.
   - `generations` supports `nix-darwin` (`/nix/var/nix/profiles/system`) without requiring `switch-to-configuration` and emits `launchctl` daemon diagnostics (`org.nixos.nix-daemon` / `systems.determinate.nix-daemon`).

4. **macOS Packaging, Flake Outputs, and Distribution:**
   - **`flake.nix`:** Derives `supportedSystems` via `nixpkgs.lib.systems.flakeExposed` (covering `x86_64-linux`, `aarch64-linux`, and `aarch64-darwin` on `nixos-unstable`, and automatically supporting `x86_64-darwin` when an Intel Mac consumer provides a `nixpkgs-26.05-darwin` input via `overlays.default` / `--override-input`), builds `BitJanitor.app` (`Info.plist` + `BitJanitor.icns`) + CLI symlink on Darwin without Linux `LD_LIBRARY_PATH` wrappers, and exports `darwinModules.default` / `darwinModules.bit-janitor`.
   - **Native macOS Releases & Homebrew:** `.github/workflows/release.yml` builds both `aarch64-apple-darwin` and `x86_64-apple-darwin` `.app` bundles (`.zip`) and headless CLI tarballs (`.tar.gz`), ad-hoc signed by default with optional Apple Developer ID signing + `notarytool` notarization when secrets are configured, alongside Homebrew Formula/Cask definitions under `packaging/homebrew/`.

## Alternatives Considered

- **`SMAppService` / `SMJobBless` privileged helper from day one:** Rejected for initial macOS support because it requires paid Developer ID code signing, notarization, and installing a persistent root launchd daemon, breaking source/Nix/unsigned Homebrew builds.
- **Querying Finder `NSURLVolumeAvailableCapacityForImportantUsageKey` for disk free space:** Rejected because it requires Objective-C runtime bindings for a single UI metric and reports volatile purgeable caches as already free, which is counter-intuitive in a cleanup tool.
- **Pinning `flake.nix` to an older `nixpkgs` branch solely for `x86_64-darwin`:** Rejected because keeping `nixos-unstable` serves Linux and Apple Silicon users while `overlays.default` + prebuilt `x86_64-darwin` GitHub Releases and Homebrew Cask/Formula cover Intel Macs cleanly.

## Consequences

- **Positive:** Native Apple Silicon and Intel macOS GUI + CLI binaries, zero new Cargo dependencies, TCC-clean startup scans, single-prompt Touch ID/password elevation, and cross-platform test coverage for macOS modules on Linux and macOS CI.
- **Negative / Trade-offs:** Unsigned/ad-hoc `.app` release builds trigger macOS Gatekeeper quarantine unless Developer ID signing/notarization secrets are provisioned; `nixpkgs` 26.11+ drops direct `x86_64-darwin` flake evaluation unless overridden to `nixpkgs-26.05-darwin`; `nix_store` intentionally skips `~/Desktop`, `~/Documents`, and `~/Downloads` at `$HOME` depth 1 to prevent modal TCC popup storms.
