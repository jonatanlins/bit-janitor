# CLI Reference

Run `bit-janitor` with no arguments to open the GUI. Pass a subcommand to use the CLI (or build the headless binary with `--no-default-features`).

## Subcommands

```sh
bit-janitor modules [--all] [--json]
bit-janitor scan [options]
bit-janitor clean [options]
bit-janitor schedule <subcommand> [options]
```

- **`modules`** — Lists cleaner modules detected for this host (`--all` shows all built-in modules).
- **`scan`** — Scans reclaimable space without modifying disk state (`--all-modules` includes non-detected modules).
- **`clean`** — Cleans selected modules and prompts for confirmation unless `--yes` or `--dry-run` is passed (non-interactive `clean --json` requires `--yes` or `--dry-run`).
- **`schedule`** — Configures, inspects, disables, views run history for, or executes unattended scheduled cleans (`status`, `set`, `disable`, `history`, `run`).

## Common Options

Available on `scan` and `clean` unless noted:

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-m, --module <id>` | Host-active set | Limit to specific module ID(s); repeatable |
| `--keep <N>` | `5` | Keep the newest `N` generations, snapshots, or package versions |
| `--days <N>` | None | Only target generations or snapshots older than `N` days |
| `--depth <N>` | `4` | Max traversal depth under `$HOME` for `result*` GC roots |
| `--journal-size <size>` | `200M` | Target size for `journalctl --vacuum-size` (positive size like `200M`, `512K`, `1G`) |
| `--tmp-days <N>` | `7` | Minimum age in days for stale temp entries |
| `--json` | Off | Emit machine-readable JSON output (requires `--yes` or `--dry-run` with `clean`) |
| `--dry-run` *(clean)* | Off | Preview actions without modifying disk or escalating privileges |
| `-y, --yes` *(clean)* | Off | Skip interactive confirmation prompt |

## Opt-in Flags (`clean`)

Higher-impact actions stay disabled unless you explicitly pass their flag:

| Flag | Module | Risk / Action |
| :--- | :--- | :--- |
| `--include-volumes` | `containers` | `Caution` — Prune unused Docker/Podman volumes |
| `--optimise-store` | `nix_store` | Hard-link deduplication via `nix store optimise` |
| `--include-autoremove` | `fedora_dnf` | `Caution` — Remove unneeded packages via `dnf autoremove` |
| `--include-ostree-rollback` | `fedora_dnf` | `Caution` — Prune unpinned `rpm-ostree` rollback deployments |
| `--include-orphans` | `arch_pacman` | `Caution` — Remove orphan packages via `pacman -Rns` |
| `--include-xcode-archives` | `xcode` | `Caution` — Remove Xcode `.xcarchive` bundles |
| `--include-apfs-snapshots` | `apfs_snapshots` | `Moderate` — Purge local Time Machine APFS snapshots |

## Privilege Escalation (`--elevator`)

Default: `--elevator auto`. See [Safety & privilege escalation](./safety.md) for how `auto` resolves on each OS.

| Value | Behavior |
| :--- | :--- |
| `auto` | Runs directly as `root`, otherwise picks the platform default |
| `run0` | Require systemd Polkit elevation (`run0`, Linux only) |
| `pkexec` | Require setuid-root `pkexec` (Linux only) |
| `osascript` | Require macOS SecurityAgent prompt (macOS only) |
| `sudo` | Require `sudo` (or direct root if UID `0`) |

## Scheduled Clean (`schedule`)

Manage recurring unattended background cleanups backed by native user-level OS schedulers: **`systemd --user` timers** (with user **`crontab`** fallback on non-systemd Linux) and **macOS `launchd` LaunchAgents** (`~/Library/LaunchAgents`).

Unattended runs enforce a strict **non-root safety invariant**: no root-required item is ever selected or executed, interactive privilege prompts never fire in the background, and overlapping runs are prevented by an exclusive non-blocking advisory lock (`schedule.lock`).

```sh
bit-janitor schedule status [--json]
bit-janitor schedule set [options]
bit-janitor schedule disable [--json]
bit-janitor schedule history [--limit <N>] [--clear] [--json]
bit-janitor schedule run [--scheduled] [--dry-run] [--json]
```

### `schedule status`

Inspects the persisted configuration, OS scheduler installation/active state, next scheduled run timestamp, eligible unattended modules, and latest run summary. When no config exists yet, reports a paused default without creating files.

- `--json` — Emit structured `ScheduleStatus` JSON.

### `schedule set`

Creates or incrementally updates the schedule configuration and applies (or unregisters, when `--enabled false`) the native OS scheduler entry before saving `schedule.json`. Omitted options keep their current persisted values; a brand-new configuration defaults to paused, `weekly` on `sun` at `03:00`, `safe` profile, and `--keep 5`.

| Flag | Default (new config) | Description |
| :--- | :--- | :--- |
| `--enabled <true\|false>` | `false` | Enable (`true`) or pause (`false`) the schedule |
| `--frequency <freq>` | `weekly` | Cadence: `daily`, `every-2-days` (aliases: `every_2_days`, `2d`), `every-3-days` (aliases: `every_3_days`, `3d`), `weekly`, or `monthly` |
| `--time <HH:MM>` | `03:00` | Local 24-hour wall-clock time (`00:00`..`23:59`) |
| `--weekday <day>` | `sun` | Day of week for `weekly` schedules (`mon`..`sun`, or full names `monday`..`sunday`) |
| `--day-of-month <1..=28>` | `1` | Day of month for `monthly` schedules (`1`–`28`) |
| `--profile <profile>` | `safe` | Risk scope: `safe` (`Safe`-risk non-root default items + safe unprivileged opt-ins) or `complete` (`Safe` and `Moderate` non-root default items + enabled unprivileged opt-ins) |
| `--keep <N>` | `5` | Keep at least the newest `N` generations/snapshots (used in `complete` profile) |
| `--days <N>` | None | Only prune generations/snapshots older than `N` days (conflicts with `--no-days`) |
| `--no-days` | Off | Clear the `--days` minimum-age filter (conflicts with `--days`) |
| `--exclude-module <ID>` | None | Exclude an unattended-eligible host-active module ID from scheduled runs; repeatable |
| `--include-module <ID>` | None | Re-include a previously excluded unattended-eligible module ID; repeatable (cannot match `--exclude-module` in the same call) |
| `--optimise-store` / `--no-optimise-store` | Off | Enable or disable `nix store optimise` during scheduled runs |
| `--include-volumes` / `--no-include-volumes` | Off | Enable or disable Docker/Podman volume pruning during `complete` runs |
| `--include-xcode-archives` / `--no-include-xcode-archives` | Off | Enable or disable macOS Xcode `.xcarchive` cleanup during `complete` runs |
| `--json` | Off | Emit updated `ScheduleStatus` JSON |

Both `--exclude-module` and `--include-module` validate against unattended-eligible host-active modules (root-only modules are already skipped by unattended runs and rejected if specified). Enabling a schedule fails loudly if no supported OS scheduler backend is available on the host.

### `schedule disable`

Pauses the schedule (`enabled = false`), removes the OS scheduler entry, and persists `schedule.json`.

- `--json` — Emit updated `ScheduleStatus` JSON.

### `schedule history`

Lists or clears recorded scheduled clean run history (retained newest-first, capped at `100` entries).

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--limit <N>` | `20` | Maximum entries to display (`0` shows all retained entries) |
| `--clear` | Off | Clear all recorded scheduled clean run history |
| `--json` | Off | Emit JSON (`{"total_entries": ..., "entries": [...]}` or `{"cleared": true}`) |

### `schedule run`

Executes an unattended cleanup using the saved schedule configuration (or a default `safe` config if none exists yet for manual runs). Exits non-zero if an executed run finishes with outcome `Partial` or `Failed`.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--scheduled` | Off | OS scheduler trigger mode: skips cleanly if disabled, inside the 10-minute deduplication window, or not yet due for `every-2-days`/`every-3-days` (with 5-minute early tolerance and automatic catch-up after sleep); updates `last_scheduled_run_at` and `anchor_date` on completion |
| `--dry-run` | Off | Preview actions without acquiring the run lock, modifying disk state, updating timestamps, or recording history |
| `--json` | Off | Emit `ScheduledRunResult` JSON |

## Examples

```sh
# Inspect all built-in modules as JSON
bit-janitor modules --all --json

# Preview cleanup keeping 3 newest items older than 14 days
bit-janitor clean --dry-run --keep 3 --days 14

# Clean specific modules non-interactively
bit-janitor clean -m dev_caches -m trash --yes

# Force a specific privilege backend
bit-janitor clean --elevator sudo
bit-janitor clean --elevator run0

# Configure a weekly safe scheduled clean on Sundays at 03:00
bit-janitor schedule set --enabled true --frequency weekly --weekday sun --time 03:00 --profile safe

# Configure a complete clean every 2 days, keeping 5 generations and excluding trash
bit-janitor schedule set --enabled true --frequency every-2-days --profile complete --keep 5 --exclude-module trash

# Check scheduler state, preview an unattended run, inspect history, or pause
bit-janitor schedule status
bit-janitor schedule run --dry-run
bit-janitor schedule history --limit 10
bit-janitor schedule disable
```
