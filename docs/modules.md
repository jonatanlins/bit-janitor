# Cleaner Modules

BitJanitor ships capability-aware cleaner modules. At startup, it inspects your OS, `/etc/os-release`, and installed tools (`Engine::for_capabilities`) so only relevant modules appear by default.

Run `bit-janitor modules` to list active modules, or `bit-janitor modules --all` to inspect all built-in modules. During unattended [Scheduled Clean](./cli.md#scheduled-clean-schedule) runs, only unprivileged items from eligible modules execute; root-only modules and root items are skipped.

## Nix

Shown on NixOS or whenever Nix or Nix profiles are detected.

| ID | What it cleans | Notes / Opt-ins |
| :--- | :--- | :--- |
| `generations` | Old NixOS, `nix-darwin`, and Home Manager generations | Protects active generation; supports `--keep` and `--days`; runs `nix-collect-garbage` and refreshes NixOS boot menu (skipped on `nix-darwin`). Works unprivileged for standalone Home Manager. |
| `nix_store` | Forgotten `result*` symlinks pointing to `/nix/store/*` under `$HOME` | Configurable `--depth` (default `4`). Prunes TCC-protected dirs and `.app` bundles on macOS. Opt-in `--optimise-store` runs `nix store optimise`. |

## Linux Distributions

| ID | Platform | What it cleans | Notes / Opt-ins |
| :--- | :--- | :--- | :--- |
| `fedora_dnf` | Fedora & derivatives | DNF4 (`/var/cache/dnf`), DNF5 (`/var/cache/libdnf5`), and `rpm-ostree cleanup --base --repomd` | Protects booted/pinned/staged deployments. Opt-in `--include-autoremove` (`Caution`) and `--include-ostree-rollback` (`Caution`). |
| `arch_pacman` | Arch Linux & derivatives | `paccache -r -k <N>` package cache, uninstalled packages (`-u -k 0`), and `yay`/`paru` caches | Retention clamped to `>= 1`; preserves `vcs.json` and `devel.toml`. Opt-in `--include-orphans` runs `pacman -Rns` (`Caution`). |
| `opensuse_zypper` | openSUSE Tumbleweed / Leap | Zypper caches (`zypper clean --all`) and superseded kernels (`zypper purge-kernels`) | — |
| `snapper` | Btrfs Snapper | Old snapshots via `snapper -c <cfg> delete --sync <id>...` | Protects `#0`, active, default subvolume, `important=yes`, and atomic pre/post pairs. Clamps `--keep >= 1`. |
| `flatpak` | Cross-distro Linux | Unused `--user` and `--system` Flatpak runtimes | Uses `flatpak uninstall --unused --noninteractive`. |
| `coredumps` | Systemd Linux | Regular `core.*` crash dumps in `/var/lib/systemd/coredump` | Falls back to `coredumpctl` when direct inspection isn't available. |

## macOS

| ID | What it cleans | Notes / Opt-ins |
| :--- | :--- | :--- |
| `homebrew` | Homebrew caches and stale downloads | Runs unprivileged `brew cleanup -s` (with `~/Library/Caches/Homebrew` fallback). |
| `xcode` | `DerivedData` and unavailable simulators (`xcrun simctl delete unavailable`) | Handles Command Line Tools-only Macs gracefully. Opt-in `--include-xcode-archives` (`Caution`). |
| `apfs_snapshots` | Local Time Machine snapshots (`com.apple.TimeMachine.<timestamp>`) | Opt-in only via `--include-apfs-snapshots` (`Moderate`). Reports `0 B` because `tmutil listlocalsnapshots` does not expose per-snapshot byte sizes. Ignores `com.apple.os.update-*` system snapshots. |
| `macos_caches` | Allowlisted browser, IDE, app, and log caches | Static compile-time allowlist only. Never blanket-deletes `~/Library/Caches/*` or `~/Library/Logs/*`, skips Safari TCC data, and refuses symlinks. |

## Cross-Platform Core

Always active on every supported OS.

| ID | What it cleans | Notes / Opt-ins |
| :--- | :--- | :--- |
| `containers` | Unused Docker/Podman images, stopped containers, and build cache | Opt-in `--include-volumes` (`Caution`) prunes unused volumes. |
| `dev_caches` | Nix (`$XDG_CACHE_HOME/nix`), Linux thumbnails, `uv`, `npm`, `pnpm`, Yarn, Cargo, Go, and `pip` caches | Preserves `$CARGO_HOME/bin`. |
| `system_temp` | Systemd journal vacuum (Linux, `--vacuum-size=200M`) and stale user items in `/tmp`, `/var/tmp`, and macOS `$TMPDIR` | Protects active Apple/session entries. An entry is stale only when both its modification and status-change times are older than `--tmp-days`, so freshly extracted archives with old timestamps are kept. |
| `trash` | Freedesktop Trash (Linux) or `~/.Trash` (macOS) | Shows an actionable Full Disk Access notice on macOS `EPERM`. |

## Reported Sizes

Cache and Trash sizes estimate the disk space a clean would free:

- Sparse files count only their allocated blocks.
- A hardlinked file counts once, and only when the clean would remove all of its links. For example, `pnpm` store files still linked from a project's `node_modules` count as `0 B`, and a cache with nothing to free is not listed.
