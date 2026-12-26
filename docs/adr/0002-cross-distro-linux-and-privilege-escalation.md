# ADR-0002: Cross-Distro Linux Support, CLI Privilege Escalation, and Native Packaging

- **Status:** Accepted (amends Decision #3 and #4 of [ADR-0001](./0001-initial-architecture.md); extended for macOS by [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md) and multi-OS capability registry by [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md); Decision #3 amended for systemd `run0` and setuid `pkexec` validation by [ADR-0005](./0005-systemd-run0-privilege-escalation.md))
- **Date:** 2026-12-09

## Context

[ADR-0001](./0001-initial-architecture.md) designed `bit-janitor` around NixOS and Polkit (`pkexec`). However, four of its six cleaner modules (`containers`, `dev_caches`, `system_temp`, `trash`) are broadly useful on any Linux distribution (Fedora, openSUSE Tumbleweed, Arch Linux, Ubuntu, Debian), and standalone Nix and Home Manager are widely used on non-NixOS Linux hosts.

Running `bit-janitor` on non-NixOS Linux surfaces three constraints:
1. **Absent or standalone Nix:** Non-NixOS hosts often lack `/nix/var/nix/profiles/system`, Home Manager profiles, or Nix itself, or use standalone single-/multi-user Nix without `experimental-features = nix-command` enabled globally.
2. **Privilege escalation gaps:** Minimal distributions, tiling window managers (Hyprland, Sway, i3) without a Polkit authentication agent, and headless SSH sessions often lack `pkexec` or a running Polkit agent, or invoke the CLI via `sudo` / `root`.
3. **Non-NixOS software distribution:** Non-NixOS users need portable binary releases, native distro packages (AUR, RPM for Fedora COPR / openSUSE OBS), and desktop integration without a Nix toolchain.

## Decision

1. **Nix-First Cross-Distro Module Availability:**
   - Keep `bit-janitor` Nix-first while supporting any Linux distribution across the 6 existing modules (`generations`, `nix_store`, `containers`, `dev_caches`, `system_temp`, `trash`).
   - `generations` and `nix_store` inspect host Nix CLI binaries (`PATH` plus `/nix/var/nix/profiles/default/bin`, `~/.nix-profile/bin`, and `$XDG_STATE_HOME/nix/profile/bin`), `/nix/store`, system profiles, and Home Manager profiles (`$XDG_STATE_HOME/nix/profiles` and legacy per-user paths), reporting `available: false` with an explicit `unavailable_reason` when absent rather than `available: true` with 0 items.
   - Standalone Home Manager without NixOS system profiles sets `requires_root = false`.
   - `nix path-info` and `nix store optimise` pass `--extra-experimental-features nix-command` so standalone Nix installs work without modifying `/etc/nix/nix.conf`.

2. **XDG & Toolchain Environment Variables with Strict Path Safety:**
   - `ScanContext::from_host` resolves `$XDG_CACHE_HOME`, `$XDG_DATA_HOME`, `$XDG_STATE_HOME`, `$CARGO_HOME`, `$GOPATH`, `$GOCACHE`, and `$NPM_CONFIG_CACHE` / `$npm_config_cache`, rejecting empty, relative, or `..`-traversal values and falling back to standard defaults.
   - `dev_caches` validates every resolved candidate path through `safety::assert_safe_user_clean_dir` (forbidding `/nix/store`, system roots, `/root`, and `$HOME` itself) before scanning or cleaning, emitting warnings if a misconfigured variable is skipped.

3. **Privilege Escalation Amendment (Preserving ADR-0001 Safety Invariants):**
   - **No Root GUI (unchanged):** `main.rs` continues to refuse launching the Iced GUI when `geteuid() == 0`.
   - **Single-Batch Elevation (unchanged):** Privileged operations across all modules still batch into at most one elevated invocation per run (`dry_run = true` performs zero elevation).
   - **GUI stays strictly on `pkexec`:** Desktop GUI runs never invoke `sudo`; missing `pkexec`, cancelled prompts (exit `126`), or missing Polkit agents (exit `127`) return `CleanerError::PrivilegeEscalationFailed` with actionable setup guidance and the CLI `--elevator sudo` alternative.
   - **CLI adds `--elevator <auto|pkexec|sudo>` (default `auto`):** Selected deterministically up front (no silent mid-flight fallback on error):
     - If `geteuid() == 0` -> run `sh -eu -c` directly.
     - Under `auto`: pick `pkexec` when a graphical session (`WAYLAND_DISPLAY` or `DISPLAY`) and `pkexec` are available; otherwise pick `sudo` when headless or `pkexec` is missing; fail loudly if neither exists.
     - Interactive TTY `sudo` inherits `stdin`/`stderr` so `Defaults use_pty` prompts work cleanly; non-interactive / `--json` sessions use `sudo -n` so scripts never hang or corrupt JSON stdout.

4. **Native Cross-Distro Distribution Strategy (No Flatpak):**
   - **GitHub Releases:** Pin GUI+CLI builds to `ubuntu-22.04` (`x86_64`) and `ubuntu-22.04-arm` (`aarch64`) for a glibc `2.35` baseline (with an `objdump` symbol check), bundling `assets/bit-janitor.desktop` and `assets/bit-janitor.svg`; build headless CLI tarballs (`--no-default-features`) statically against `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.
   - **Native Distro Metadata:** Maintain Arch Linux AUR `PKGBUILD`s (`bit-janitor` and `bit-janitor-cli`) and a cross-distro RPM `.spec` (`bit-janitor` with `--without gui` option) compatible with Fedora COPR and openSUSE OBS.
   - **Explicitly Avoid Flatpak:** Flatpak sandboxing is intentionally rejected because `bit-janitor` requires direct host access to `/nix/store`, `/nix/var/nix/profiles`, systemd journals, Docker/Podman sockets, host Polkit, and arbitrary `$HOME` toolchain caches; exposing those paths through Flatpak overrides defeats the sandbox model and introduces portal/escalation fragility.

## Alternatives Considered

- **Silent mid-flight fallback from `pkexec` to `sudo` on error:** Rejected because `AGENTS.md` forbids silent fallbacks and switching to a TTY password prompt mid-run fails or hangs in GUI/JSON/non-interactive contexts; deterministic up-front resolution (`--elevator auto|pkexec|sudo`) is predictable and auditable.
- **Shipping a Flatpak package:** Rejected due to extensive host filesystem, socket, and privilege escalation requirements incompatible with Flatpak's sandbox boundaries.
- **Building GUI releases on `ubuntu-latest` (glibc 2.39+):** Rejected because binaries linked against newer glibc versions fail to start on older LTS distros such as Debian 12, openSUSE Leap, and Ubuntu 22.04.

## Consequences

- **Positive:** Seamless experience across NixOS, standalone Nix/Home Manager, and non-NixOS Linux distributions; zero-dependency static musl CLI releases; clear diagnostics on tiling WMs and headless servers.
- **Negative / Trade-offs:** Additional packaging metadata (`packaging/aur/`, `packaging/rpm/`) and multi-arch release jobs must stay version-synced with `Cargo.toml` and `flake.nix` on releases.
