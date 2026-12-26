# BitJanitor

> An open-source (MIT) Nix-first disk-cleaning and maintenance application for **NixOS**, **Linux**, and **macOS**, written 100% in **Rust** with an **Iced** GUI and a built-in `clap` CLI.

## Features

- **16 capability-aware modular cleaners across NixOS, Linux, and macOS:**
  - Automatically detects the host OS, `/etc/os-release` distro family, and installed tools (`Engine::for_capabilities`) so only platform-relevant cleaners appear by default (`bit-janitor modules` lists active modules; `--all` / `--all-modules` reveals the full catalog):
  - **Nix (shown on NixOS or when Nix / profiles are detected):**
    1. **NixOS / `nix-darwin` & Home Manager Generations (`generations`)** — Lists old system (`/nix/var/nix/profiles/system-*-link`) and Home Manager (`$XDG_STATE_HOME/nix/profiles/home-manager-*-link` or legacy per-user profile) generations, protects the active generation, supports retention rules (`--keep <N>`, `--days <N>`), runs `nix-collect-garbage`, and refreshes the boot menu via `/run/current-system/bin/switch-to-configuration boot` on NixOS (skipped cleanly on `nix-darwin`). Works unprivileged for standalone Home Manager.
    2. **Nix Store & Orphan GC Roots (`nix_store`)** — Scans `$HOME` (configurable `--depth`, default `4`) for forgotten `result*` symlinks pointing to `/nix/store/*`, runs `nix-collect-garbage`, and supports optional `nix store optimise` hard-link deduplication (pruning TCC-protected `$HOME` dirs and opaque `.app` bundles on macOS).
  - **Fedora & Derivatives (`fedora_dnf`):**
    3. **Fedora Packages (DNF4 / DNF5 / `rpm-ostree`) (`fedora_dnf`)** — Cleans DNF4 (`/var/cache/dnf`) and Fedora 41+ DNF5 (`/var/cache/libdnf5`) caches, keeps `dnf autoremove` strictly opt-in (`Caution`, `--include-autoremove`), and supports atomic Silverblue/Kinoite `rpm-ostree cleanup --base --repomd` while protecting booted/pinned/staged deployments (`--rollback` opt-in `Caution`).
  - **Arch Linux & Derivatives (`arch_pacman`):**
    4. **Arch Linux Packages (Pacman & AUR) (`arch_pacman`)** — Safely prunes `/var/cache/pacman/pkg` via `paccache -r -k <N>` (retention clamped to `>= 1`; never wipes `/var/cache/pacman/pkg` directly) and uninstalled packages (`paccache -r -u -k 0`), clears `yay` / `paru` caches while preserving `vcs.json` / `devel.toml`, and keeps `pacman -Rns` orphan removal strictly opt-in (`Caution`, `--include-orphans`).
  - **openSUSE Tumbleweed / Leap (`opensuse_zypper`, `snapper`):**
    5. **openSUSE Packages (`opensuse_zypper`)** — Clears Zypper caches (`zypper clean --all`) and purges superseded multiversion kernels (`zypper purge-kernels`).
    6. **Btrfs Snapper Snapshots (`snapper`)** — Parses `snapper --utc --csvout` + `btrfs subvolume get-default /` to prune old snapshots using explicit snapshot IDs (`snapper -c <cfg> delete --sync <id>...`), strictly protecting `#0`, active, default, `important=yes`, and atomic pre/post pairs while enforcing `--keep >= 1` and conservative `--days` filtering.
  - **Cross-Distro Linux (`flatpak`, `coredumps`):**
    7. **Flatpak Unused Runtimes (`flatpak`)** — Detects and uninstalls unused `--user` and `--system` runtimes safely via `flatpak uninstall --unused --noninteractive`.
    8. **Systemd Coredumps (`coredumps`)** — Measures regular `core.*` crash dumps in `/var/lib/systemd/coredump` (with `coredumpctl` fallback) and removes them safely.
  - **macOS Native (`homebrew`, `xcode`, `apfs_snapshots`, `macos_caches`):**
    9. **Homebrew Cache & Cleanup (`homebrew`)** — Graduated out of `dev_caches`; runs unprivileged `brew cleanup -s` (with `~/Library/Caches/Homebrew` fallback).
    10. **Xcode Artifacts & Simulators (`xcode`)** — Clears `~/Library/Developer/Xcode/DerivedData` and unavailable simulators (`xcrun simctl delete unavailable`), keeps `Archives` strictly opt-in (`Caution`, `--include-xcode-archives`), and handles CLT-only Macs gracefully.
    11. **APFS Local Time Machine Snapshots (`apfs_snapshots`)** — Lists and optionally purges `com.apple.TimeMachine.<timestamp>` snapshots via `tmutil deletelocalsnapshots` (`Moderate`, opt-in via `--include-apfs-snapshots`), strictly ignoring `com.apple.os.update-*` system snapshots.
    12. **macOS App Caches & Logs (`macos_caches`)** — Cleans only a static compile-time allowlist of browser/IDE/app/log caches (never blanket `~/Library/Caches/*` or `~/Library/Logs/*`, never Safari TCC data, refuses symlinks).
  - **Cross-Platform Core (always active):**
    13. **Containers (`containers`)** — Detects Docker and/or Podman, estimates reclaimable space from unused images, stopped containers, and build cache, and keeps volume pruning strictly opt-in (`Caution`).
    14. **Developer & User Caches (`dev_caches`)** — Clears Nix (`$XDG_CACHE_HOME/nix`), desktop thumbnails (Linux), `uv`, `npm`, `pnpm`, Yarn Classic/Berry, Cargo (preserving `$CARGO_HOME/bin`), Go, and `pip` caches.
    15. **System Logs & Temporary Files (`system_temp`)** — Vacuums systemd journals on Linux (`--vacuum-size=200M`) and cleans stale user-owned items in `/tmp`, `/var/tmp`, and macOS `$TMPDIR` while protecting active Apple/session entries.
    16. **User Trash (`trash`)** — Empties Freedesktop Trash (Linux) or `~/.Trash` (macOS, with actionable Full Disk Access notice on `EPERM`).
- **Single-Binary Dual Mode:** Launches the native Iced GUI when invoked with no arguments (from a `.desktop` launcher on Linux or `BitJanitor.app` on macOS), or runs the CLI when invoked with subcommands/flags.
- **Headless CLI Build (`packages.cli` / `*-linux-musl` / `*-macos.tar.gz`):** Compiles with `--no-default-features` for servers and terminal-only workflows without GUI dependencies.

## Safety Guarantees

- **Never runs the GUI as `root`:** `bit-janitor` explicitly refuses to start the Iced interface under UID `0`.
- **Hard Path Guards:** Refuses direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, package/system databases (`/var/lib/rpm`, `/var/lib/dnf`, `/var/lib/pacman`, `/var/cache/pacman/pkg`, `/var/lib/flatpak`), SIP-protected `/System/Library` and `/System/Applications`, system roots (`/`, `/root`, `/etc`, `/var/cache`, `/var/cache/dnf`, `/var/cache/libdnf5`, `/var/cache/zypp`, `/var/lib/systemd`, `/tmp`, `/System`, `/Library`, `/Applications`, `/Users`, `/Volumes`, `/private/*`, ...), `$HOME` itself, and protected user folders (`~/Library`, `~/Library/Caches`, `~/Library/Logs`, `~/Library/Developer`, `~/Library/Developer/Xcode`, `~/Documents`, `~/Desktop`, `~/Downloads`, etc.) with case-insensitive checks on macOS APFS. Store/DB/snapshot reclamation always delegates to official platform tools.
- **Single-Prompt, Task-Resilient Privilege Escalation:** Root-required actions across all selected modules execute inside at most **one** elevated invocation per clean run (`run0` / `pkexec` / `osascript` / `sudo` / direct `sh`). Independent privileged tasks are nonce-delimited so a failure in one package manager never aborts unrelated tasks or masks already-cleaned modules.
  - **Linux GUI:** Uses Polkit (preferring SUID-free systemd `run0` when systemd is running, otherwise setuid-root `pkexec`) and provides actionable diagnostics if `run0`/setuid `pkexec` or a Polkit authentication agent is missing.
  - **macOS GUI:** Uses a single native macOS SecurityAgent prompt (`osascript ... with administrator privileges`, supporting Touch ID and password) with strict POSIX + AppleScript quoting and root-owned Nix `PATH` hygiene.
  - **CLI:** Supports `--elevator <auto|run0|pkexec|osascript|sudo>` (default `auto`: runs directly when already `root`; in graphical Linux sessions prefers `run0`, then setuid-root `pkexec`, then `sudo`; on headless Linux sessions prefers `sudo`, then `run0`, then setuid-root `pkexec`; on macOS prefers `sudo`, falling back to `osascript`).
- **Dry-Run Support:** The CLI (`bit-janitor clean --dry-run`) inspects and reports planned actions without mutating disk state or escalating privileges.
- **APFS Disk Reporting Note (macOS):** Disk usage queries `/System/Volumes/Data` via 64-bit `statfs(2)` and reports conservative non-purgeable free space (matching `df`), rather than counting volatile purgeable Time Machine snapshots/caches as available free space.

## NixOS, `nix-darwin` & Nix Flake Installation

### Run Directly

```bash
# GUI + CLI
nix run github:jonatanlins/bit-janitor

# Headless CLI only
nix run github:jonatanlins/bit-janitor#cli -- scan
```

### Add to Your NixOS Flake Configuration

#### Option 1: NixOS Module (Recommended)

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bit-janitor = {
      url = "github:jonatanlins/bit-janitor";
      # Optional: reuse your system's nixpkgs pin on nixos-unstable
      # inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, bit-janitor, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bit-janitor.nixosModules.default
        {
          programs.bit-janitor.enable = true;
          # Or for headless servers:
          # programs.bit-janitor.headless = true;
        }
      ];
    };
  };
}
```

For GUI installs (`headless = false`), the module also sets `security.polkit.enable = lib.mkDefault true;` so SUID-free systemd `run0` Polkit elevation works out of the box (without requiring `security.polkit.enablePkexecWrapper = true`).

#### Option 2: `nix-darwin` Module (macOS Apple Silicon & Intel)

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    bit-janitor = {
      url = "github:jonatanlins/bit-janitor";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nix-darwin, bit-janitor, ... }: {
    darwinConfigurations.my-mac = nix-darwin.lib.darwinSystem {
      system = "aarch64-darwin";
      modules = [
        bit-janitor.darwinModules.default
        {
          programs.bit-janitor.enable = true;
          # Or CLI only:
          # programs.bit-janitor.headless = true;
        }
      ];
    };
  };
}
```

> **Intel Macs (`x86_64-darwin`) with Nix:** Nixpkgs 26.11 (`nixos-unstable`) dropped `x86_64-darwin` evaluation, so `x86_64-darwin` users on Nix should set `nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin"` with `bit-janitor.inputs.nixpkgs.follows = "nixpkgs"` (or apply `bit-janitor.overlays.default`), or install the prebuilt Intel macOS `.zip`/Homebrew Cask below.

#### Option 3: Overlay (`pkgs.bit-janitor` / Home Manager)

Register `bit-janitor.overlays.default` once, then reference `bit-janitor` or `bit-janitor-cli` directly from `pkgs` (including in Home Manager via `home.packages = with pkgs; [ bit-janitor ];` on NixOS, non-NixOS Linux, and macOS):

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bit-janitor.url = "github:jonatanlins/bit-janitor";
  };

  outputs = { self, nixpkgs, bit-janitor, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ({ pkgs, ... }: {
          nixpkgs.overlays = [ bit-janitor.overlays.default ];
          environment.systemPackages = with pkgs; [
            bit-janitor
            # Or for headless servers:
            # bit-janitor-cli
          ];
        })
      ];
    };
  };
}
```

#### Option 4: Direct Package Reference

```nix
environment.systemPackages = [
  bit-janitor.packages.${pkgs.stdenv.hostPlatform.system}.bit-janitor # or .default
  # Or for headless servers:
  # bit-janitor.packages.${pkgs.stdenv.hostPlatform.system}.bit-janitor-cli # or .cli
];
```

## macOS Installation (Without Nix / Homebrew)

`bit-janitor` works on Apple Silicon (`aarch64-darwin`) and Intel (`x86_64-darwin`) Macs running macOS 13 (Ventura) or newer, with or without `nix-darwin`, Home Manager, or standalone Nix.

### Option 1: GitHub Release Archives (`aarch64` & `x86_64`)

- **GUI + CLI (`bit-janitor-v*-macos.zip`):** Contains `BitJanitor.app` (with embedded `Contents/MacOS/bit-janitor` CLI binary):
  ```bash
  ditto -xk bit-janitor-v<version>-aarch64-macos.zip /Applications/
  # Optional: symlink CLI onto PATH
  sudo ln -sf /Applications/BitJanitor.app/Contents/MacOS/bit-janitor /usr/local/bin/bit-janitor
  ```
- **Headless CLI (`bit-janitor-cli-v*-macos.tar.gz`):**
  ```bash
  tar -xzf bit-janitor-cli-v<version>-aarch64-macos.tar.gz
  sudo install -m755 bit-janitor-cli-v<version>-aarch64-macos/bit-janitor /usr/local/bin/bit-janitor
  ```

> **Gatekeeper & macOS Permissions Notes:**
> - **Gatekeeper (unsigned/ad-hoc releases):** If you see *"BitJanitor cannot be opened because the developer cannot be verified"*, allow it under **System Settings → Privacy & Security** or run `xattr -dr com.apple.quarantine /Applications/BitJanitor.app`.
> - **Full Disk Access (optional, for `~/.Trash`):** macOS TCC blocks `readdir("~/.Trash")` unless Full Disk Access is granted. If omitted, `bit-janitor` simply marks `trash` as unavailable with instructions while cleaning all other categories cleanly without popup storms.

### Option 2: Homebrew Templates

Homebrew packaging templates are maintained in:
- GUI App + CLI Cask: [packaging/homebrew/Casks/bit-janitor.rb](./packaging/homebrew/Casks/bit-janitor.rb)
- Headless CLI Formula: [packaging/homebrew/Formula/bit-janitor-cli.rb](./packaging/homebrew/Formula/bit-janitor-cli.rb)

### Option 3: Build from Source on macOS

```bash
# Install Rust (1.85+) and Xcode Command Line Tools (`xcode-select --install`), then:
cargo build --release --locked
# Or headless CLI only:
cargo build --release --locked --no-default-features
```

To assemble a `.app` bundle locally from `target/release/bit-janitor`, install `librsvg` (`brew install librsvg`) and generate `BitJanitor.icns` with [packaging/macos/make-icns.sh](./packaging/macos/make-icns.sh) alongside [packaging/macos/Info.plist](./packaging/macos/Info.plist).

## Non-NixOS Linux Installation

`bit-janitor` works on Fedora, openSUSE Tumbleweed, Arch Linux, Ubuntu, Debian, and other Linux distributions (with or without standalone Nix / Home Manager installed).

> **Note on Flatpak:** Flatpak packages are intentionally not provided. `bit-janitor` requires direct host access to `/nix/store`, `/nix/var/nix/profiles`, systemd journals, Docker/Podman sockets, host Polkit, and `$HOME` toolchain caches—punching holes across a Flatpak sandbox defeats sandboxing while breaking privilege escalation.

### Option 1: GitHub Release Tarballs (`x86_64` & `aarch64`)

Download the latest archive from GitHub Releases:
- **GUI + CLI (`*-linux.tar.gz`, glibc `2.35+`):** Includes `bit-janitor`, `bit-janitor.desktop`, and `bit-janitor.svg`:
  ```bash
  tar -xzf bit-janitor-v<version>-x86_64-linux.tar.gz
  cd bit-janitor-v<version>-x86_64-linux
  install -Dm755 bit-janitor ~/.local/bin/bit-janitor
  install -Dm644 bit-janitor.desktop ~/.local/share/applications/bit-janitor.desktop
  install -Dm644 bit-janitor.svg ~/.local/share/icons/hicolor/scalable/apps/bit-janitor.svg
  ```
- **Headless CLI (`*-linux-musl.tar.gz`, statically linked):** Zero runtime dependencies; works on any Linux distro including Alpine and minimal servers:
  ```bash
  tar -xzf bit-janitor-cli-v<version>-x86_64-linux-musl.tar.gz
  sudo install -Dm755 bit-janitor-cli-v<version>-x86_64-linux-musl/bit-janitor /usr/local/bin/bit-janitor
  ```

### Option 2: Arch Linux (AUR Metadata)

Packaging definitions for Arch Linux (`x86_64` and `aarch64`) are provided in:
- Full GUI + CLI: [packaging/aur/PKGBUILD](./packaging/aur/PKGBUILD) (`makepkg -si`)
- Headless CLI only: [packaging/aur/cli/PKGBUILD](./packaging/aur/cli/PKGBUILD) (`makepkg -si`)

### Option 3: Fedora & openSUSE (RPM Spec for COPR / OBS)

A portable cross-distro RPM spec targeting both Fedora COPR and openSUSE OBS is maintained in [packaging/rpm/bit-janitor.spec](./packaging/rpm/bit-janitor.spec):

```bash
# Full GUI + CLI package
rpmbuild -ba packaging/rpm/bit-janitor.spec

# Headless CLI package (`bit-janitor-cli`)
rpmbuild -ba --without gui packaging/rpm/bit-janitor.spec
```

### Option 4: Build from Source on Linux

Install the Rust toolchain (1.85+) and, for GUI builds, Wayland/X11/OpenGL/Vulkan development libraries:

- **Fedora:** `sudo dnf install cargo rust pkgconf-pkg-config wayland-devel libxkbcommon-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel libxcb-devel mesa-libGL-devel vulkan-loader-devel fontconfig-devel freetype-devel expat-devel`
- **openSUSE Tumbleweed:** `sudo zypper install cargo rust pkg-config wayland-devel libxkbcommon-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel libxcb-devel Mesa-libGL-devel vulkan-devel fontconfig-devel freetype2-devel libexpat-devel`
- **Arch Linux:** `sudo pacman -S rust pkgconf wayland libxkbcommon libx11 libxcursor libxrandr libxi libxcb libglvnd vulkan-icd-loader fontconfig freetype2 expat`
- **Ubuntu / Debian:** `sudo apt install cargo pkg-config libwayland-dev libxkbcommon-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libxcb1-dev libgl1-mesa-dev libvulkan-dev libfontconfig1-dev libfreetype-dev libexpat1-dev`

Then build and install:

```bash
# GUI + CLI
cargo build --release --locked
install -Dm755 target/release/bit-janitor ~/.local/bin/bit-janitor
install -Dm644 assets/bit-janitor.desktop ~/.local/share/applications/bit-janitor.desktop
install -Dm644 assets/bit-janitor.svg ~/.local/share/icons/hicolor/scalable/apps/bit-janitor.svg

# Or headless CLI only (needs only a Rust toolchain)
cargo build --release --locked --no-default-features
```

> **Tiling WMs (Hyprland, Sway, i3):** Graphical Polkit prompts (`run0` / `pkexec`) require a running Polkit authentication agent (e.g., `polkit-kde-authentication-agent-1`, `hyprpolkitagent`, `polkit-gnome`, `lxpolkit`). If no agent is running, use the CLI with `bit-janitor clean --elevator sudo`.

## CLI Usage

```bash
# List cleaner modules detected on this host (add --all for the full 16-module catalog)
bit-janitor modules
bit-janitor modules --all --json

# Scan host-active categories (add --all-modules to scan every built-in module)
bit-janitor scan
bit-janitor scan --json

# Preview cleanup keeping the newest 3 generations/snapshots/package versions or items older than 14 days
bit-janitor clean --dry-run --keep 3 --days 14

# Clean specific modules non-interactively
bit-janitor clean -m dev_caches -m trash --yes

# Choose privilege escalation backend explicitly (default: auto)
bit-janitor clean --elevator sudo
bit-janitor clean --elevator run0        # Linux systemd + Polkit (SUID-free)
bit-janitor clean --elevator pkexec      # Linux desktop (requires setuid pkexec)
bit-janitor clean --elevator osascript   # macOS SecurityAgent prompt

# Explicit opt-in flags for higher-impact cleanup targets
bit-janitor clean --include-volumes --optimise-store
bit-janitor clean --include-autoremove --include-ostree-rollback  # Fedora
bit-janitor clean --include-orphans                               # Arch Linux
bit-janitor clean --include-xcode-archives --include-apfs-snapshots  # macOS
```

## Architecture

See [docs/architecture.md](./docs/architecture.md), [ADR-0001](./docs/adr/0001-initial-architecture.md), [ADR-0002](./docs/adr/0002-cross-distro-linux-and-privilege-escalation.md), [ADR-0003](./docs/adr/0003-macos-support-and-cross-platform-privileges.md), [ADR-0004](./docs/adr/0004-multi-os-module-registry-and-resilient-batching.md), and [ADR-0005](./docs/adr/0005-systemd-run0-privilege-escalation.md):

- `src/core/` (`bit_janitor::core`) — Decoupled cleaning engine, capability detector (`platform.rs`), `CleanerModule` trait, `CommandRunner` abstraction (`SystemCommandRunner` + `MockCommandRunner`), safety guards, and all 16 cleaner modules.
- `src/cli/` (`bit_janitor::cli`) — `clap` CLI (`modules`, `scan`, `clean`) and human/JSON formatters.
- `src/gui/` (`bit_janitor::gui`, feature `gui`) — Iced 0.14 dark-mode GUI ("Midnight Utility System") with persistent navigation + root/data volume telemetry sidebar, Smart Scan circular hero ring + responsive module gauge card grid, Module Detail table with retention/min-age controls and warnings, dynamic Caution confirmation modal, full-page timestamped Execution Logs with severity filters, and Coming Soon roadmap previews.
- `packaging/` — Cross-platform packaging definitions (`aur/`, `rpm/`, `macos/`, `homebrew/`).
- `.github/workflows/` & `release-please-config.json` — CI checks (`ci.yml`) and automated semantic versioning, changelog generation, and multi-platform binary release publishing (`release.yml` via `release-please`).

## Development & Releases

```bash
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
```

All changes must be made on a dedicated [Conventional Branch](https://conventionalbranch.org/) off `main` (using `feature/`, `bugfix/`, `hotfix/`, or `chore/`) and merged via a Pull Request with a [Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/) commits and PR title (see [CONTRIBUTING.md](./CONTRIBUTING.md) for the full contribution workflow). Releases and semantic version bumps are automated via [`release-please`](https://github.com/googleapis/release-please) in [`.github/workflows/release.yml`](./.github/workflows/release.yml): squash-merging PRs into `main` opens or updates a Release PR that bumps `Cargo.toml`, `Cargo.lock`, `CHANGELOG.md`, `flake.nix`, `packaging/`, and `README.md` together, and merging that Release PR consolidates the release by creating the Git tag, GitHub Release, and cross-platform Linux/macOS binary artifacts.

## License

[MIT](./LICENSE) — GUI builds also bundle static IBM Plex Sans and IBM Plex Mono fonts under the [SIL Open Font License 1.1](./assets/fonts/OFL-IBM-Plex.txt).
