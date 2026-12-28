# CLI Reference

Run `bit-janitor` with no arguments to open the GUI. Pass a subcommand to use the CLI (or build the headless binary with `--no-default-features`).

## Subcommands

```sh
bit-janitor modules [--all] [--json]
bit-janitor scan [options]
bit-janitor clean [options]
```

- **`modules`** — Lists cleaner modules detected for this host (`--all` shows all built-in modules).
- **`scan`** — Scans reclaimable space without modifying disk state (`--all-modules` includes non-detected modules).
- **`clean`** — Cleans selected modules and prompts for confirmation unless `--yes` or `--dry-run` is passed (non-interactive `clean --json` requires `--yes` or `--dry-run`).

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
```
