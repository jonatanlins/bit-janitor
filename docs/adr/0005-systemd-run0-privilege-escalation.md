# ADR-0005: SUID-Free systemd `run0` Privilege Escalation and Setuid `pkexec` Validation

- **Status:** Accepted (amends Decision #3 of [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md); extends [ADR-0001](./0001-initial-architecture.md), [ADR-0003](./0003-macos-support-and-cross-platform-privileges.md), and [ADR-0004](./0004-multi-os-module-registry-and-resilient-batching.md))
- **Date:** 2026-12-26

## Context

[ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md) fixed Linux GUI privilege escalation to `pkexec` (Polkit) and checked `pkexec` availability using only POSIX execute bits (`mode & 0o111 != 0`).

Starting with NixOS `NixOS/nixpkgs#530106` (commit `e88efa73`, *"nixos/polkit: make pkexec opt-in"*), `security.polkit.enable = true` no longer creates the setuid wrapper `/run/wrappers/bin/pkexec` by default (`security.polkit.enablePkexecWrapper` defaults to `false`). Instead, NixOS recommends systemd's `run0` (available since systemd 256), which authenticates via Polkit without any setuid-root binary.

On affected NixOS hosts (including NixOS 27.05):

1. `/run/current-system/sw/bin/pkexec` remains on `PATH` with mode `0555` (non-setuid).
2. Checking only execute bits selects that unusable `pkexec`, which exits with code `127` and stderr `pkexec must be setuid root`.
3. `classify_pkexec_failure` treated every `status == Some(127)` as `"Polkit authentication failed or no Polkit authentication agent is running"`, discarding the real `stderr` and misleading users whose Polkit authentication agent was already running.

## Decision

1. **Support systemd `run0` as a First-Class Linux Polkit Backend:**
   - Add `PrivilegeEscalator::Polkit` (new Linux GUI default) and `PrivilegeEscalator::Run0` / `EffectiveEscalator::Run0`.
   - Extend the CLI `--elevator` flag to `<auto|run0|pkexec|osascript|sudo>`.
   - Invoke `run0` without `--pipe` (added in systemd v257) so systemd v256+ uses direct pipe stdio automatically when stdin is `Stdio::null()` and stdout/stderr are piped:
     `run0 --background= --description="BitJanitor cleanup" -- sh -u -c <batch_script>`.
   - Preserve the existing single-prompt, nonce-delimited resilient batch script (ADR-0001..0004) and root-owned Nix `PATH` hygiene.

2. **Deterministic Up-Front Backend Resolution (No Silent Mid-Flight Fallback):**
   - `PrivilegeEscalator::Polkit` (Linux GUI default): selects `run0` when `run0` is on `PATH` and `/run/systemd/system` exists; otherwise selects setuid-root `pkexec`; otherwise fails loudly with actionable guidance (`run0`, NixOS `security.polkit.enablePkexecWrapper = true`, or CLI `--elevator sudo`).
   - `PrivilegeEscalator::Auto` (CLI default):
     - UID `0` -> direct `sh`.
     - Linux graphical session (`WAYLAND_DISPLAY` or `DISPLAY`) -> `run0`, else setuid-root `pkexec`, else `sudo`.
     - Linux headless session -> `sudo`, else `run0`, else setuid-root `pkexec`.
     - macOS -> unchanged (`sudo`, else `osascript`).
   - `PrivilegeEscalator::Run0` / `Pkexec` / `Sudo` / `Osascript` remain strict and never fall back to another backend.

3. **Validate `pkexec` Setuid-Root Status & Preserve Real Failure Diagnostics:**
   - Introduce `PkexecStatus::{Missing, NotSetuidRoot, Usable}`. `SystemCommandRunner::resolve_pkexec_in_dirs` requires `uid == 0 && mode & 0o4000 != 0` (following symlinks) when not running as root, and passes the resolved setuid `pkexec` path when executing.
   - Check `"setuid root"` / `"must be setuid"` in `classify_pkexec_failure` **before** matching `status == Some(127)`, and match both bare command names and full paths (`is_program_name`).
   - Add `classify_run0_failure` to translate `run0` missing-binary, user cancellation/dismissal, Polkit/access-denied, and systemd bus errors into actionable `CleanerError::PrivilegeEscalationFailed` messages while passing inner command failures through untouched.

4. **NixOS Flake Module Stays SUID-Free:**
   - Keep `nixosModules.bit-janitor` setting only `security.polkit.enable = lib.mkDefault true` for GUI installs; do **not** opt users into `security.polkit.enablePkexecWrapper = true` when `run0` works natively via Polkit.

## Alternatives Considered

- **Enabling `security.polkit.enablePkexecWrapper = true` in `flake.nix` only:** Rejected as the primary fix because it re-introduces a setuid-root binary that NixOS upstream intentionally made opt-in, and does not fix non-NixOS systems moving away from setuid `pkexec`.
- **Silent runtime fallback from `run0` to `pkexec` or `sudo` after execution fails:** Rejected per `AGENTS.md` (no silent fallbacks) and [ADR-0002](./0002-cross-distro-linux-and-privilege-escalation.md); deterministic up-front resolution keeps behavior auditable and avoids surprise password prompts.

## Consequences

- **Positive:** Works out of the box on NixOS 27.05+ and modern systemd Linux distributions without setuid `pkexec`; keeps backward compatibility with setuid `pkexec` on non-systemd/older Linux distros; eliminates misleading "no Polkit agent" errors when `pkexec` lacks the setuid bit.
- **Negative / Trade-offs:** Linux GUI copy uses generic `"Polkit"` wording rather than hardcoding `"pkexec"`, and `PrivilegeEscalator` / `EscalationEnvironment` gain `Polkit`/`Run0` and `PkexecStatus`.
