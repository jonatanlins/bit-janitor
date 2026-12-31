# Safety & Privilege Escalation

BitJanitor is designed to clean aggressively where it is safe and fail loudly everywhere else.

## Core Guarantees

- **Never runs the GUI as `root`:** Launching the Iced interface under UID `0` exits with an error.
- **Dry-run mode:** `bit-janitor clean --dry-run` inspects and reports planned actions without modifying disk state or escalating privileges.
- **Official tool delegation:** Package databases, Nix stores, and snapshots are modified only through official tools (`nix*`, `dnf*`, `rpm-ostree`, `paccache`/`pacman`, `zypper`, `snapper`, `flatpak`, `brew`, `xcrun`, `tmutil`).
- **Unprivileged unattended schedules:** Scheduled background cleans (`bit-janitor schedule`) run strictly as a regular non-root user—`schedule set` and `schedule run` refuse execution as root (UID `0`), no root items are ever selected or executed, root-only opt-ins are rejected, and overlapping runs are blocked with an advisory file lock (`schedule.lock`).
- **Per-module error isolation:** `Engine::scan_all` and `Engine::clean_all` isolate unexpected failures per module (while still propagating cancellation) and validate `$HOME`/`$USER` before resolving user paths.
- **Strictly read-only Disk Analyzer:** `bit-janitor analyze` and the GUI **Disk Analyzer** view perform metadata-only traversal without modifying, moving, or deleting any files. They never invoke cleaner modules or `core::safety` removal helpers, expose zero deletion controls (offering only `Copy Path` and OS file-manager `Reveal`), and emit purely observational insights so you decide and act manually outside BitJanitor.

## Hard Path Guards

Direct deletion helpers in `src/core/safety/` reject:

- Nix internals: `/nix/store`, `/nix/var/nix/profiles`.
- Package and system databases: `/var/lib/rpm`, `/var/lib/dnf`, `/var/lib/pacman`, `/var/cache/pacman/pkg`, `/var/lib/flatpak`.
- Linux system roots: `/`, `/root`, `/etc`, `/usr`, `/boot`, `/proc`, `/sys`, `/dev`, `/run`, `/var/cache`, `/var/cache/dnf`, `/var/cache/libdnf5`, `/var/cache/zypp`, `/var/lib/systemd`, `/tmp`.
- macOS system and SIP paths: `/System`, `/System/Library`, `/System/Applications`, `/Library`, `/Applications`, `/Users`, `/Volumes`, `/private/*`.
- User roots (case-insensitive on macOS APFS): `$HOME`, `~/Library`, `~/Library/Caches`, `~/Library/Logs`, `~/Library/Developer`, `~/Library/Developer/Xcode`, `~/Documents`, `~/Desktop`, `~/Downloads`, and similar protected folders.

Direct removals in temp, trash, and GC-root directories also enforce strict base-directory containment so paths cannot escape their target root.

## Single-Prompt, Task-Resilient Elevation

All root-required tasks from a clean run execute in at most **one** elevated batch with a restricted root-owned Nix `PATH`. Tasks are separated by nonce delimiters so a failure in one package manager never aborts unrelated tasks or masks completed cleanups.

| Frontend / Mode | Resolution order |
| :--- | :--- |
| **Linux GUI** | Polkit: `run0` (when `run0` is on `PATH` and systemd is running), otherwise setuid-root `pkexec` |
| **macOS GUI** | Single SecurityAgent prompt via `osascript ... with administrator privileges` (Touch ID or password) |
| **CLI (`--elevator auto`)** | Direct `sh` if UID `0` · Linux graphical: `run0` → setuid `pkexec` → `sudo` · Linux headless: `sudo` → `run0` → setuid `pkexec` · macOS: `sudo` → `osascript` |

Explicit `--elevator` values (`run0`, `pkexec`, `osascript`, `sudo`) never fall back to another backend.

## macOS APFS Disk Reporting

Disk usage queries `/System/Volumes/Data` via 64-bit `statfs(2)` and reports conservative non-purgeable free space (matching `df`). Volatile purgeable caches and local Time Machine snapshots are not counted as free space.
