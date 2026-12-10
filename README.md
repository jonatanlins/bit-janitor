# BitJanitor

> An open-source (MIT) Nix-first disk-cleaning and maintenance application for **NixOS**, **Linux**, and **macOS**, written 100% in **Rust** with an **Iced** GUI and a built-in `clap` CLI.

## Features

- **Six modular cleaners (Nix-first across Linux & macOS):**
  1. **NixOS / `nix-darwin` & Home Manager Generations (`generations`)** — Lists old system (`/nix/var/nix/profiles/system-*-link`) and Home Manager (`$XDG_STATE_HOME/nix/profiles/home-manager-*-link` or legacy per-user profile) generations, protects the active generation, supports retention rules (`--keep <N>`, `--days <N>`), runs `nix-collect-garbage`, and refreshes the boot menu via `/run/current-system/bin/switch-to-configuration boot` on NixOS (skipped cleanly on `nix-darwin`). Works unprivileged for standalone Home Manager, and gracefully reports `Unavailable` when neither system nor Home Manager profiles exist.
  2. **Nix Store & Orphan GC Roots (`nix_store`)** — Scans `$HOME` (configurable `--depth`, default `4`) for forgotten `result*` symlinks pointing to `/nix/store/*`, runs `nix-collect-garbage`, and supports optional `nix store optimise` hard-link deduplication (works with NixOS, `nix-darwin`, and standalone single-/multi-user Nix, or reports `Unavailable` when Nix is not installed). On macOS, automatically prunes TCC-protected top-level folders (`~/Library`, `~/Desktop`, `~/Documents`, `~/Downloads`, etc.) and opaque `.app` bundles to avoid permission popup storms.
  3. **Containers (`containers`)** — Detects Docker and/or Podman, estimates reclaimable space from unused images, stopped containers, and build cache, and keeps volume pruning strictly opt-in (`Caution`).
  4. **Developer & User Caches (`dev_caches`)** — Measures and clears Nix (`$XDG_CACHE_HOME/nix`), desktop thumbnails (`$XDG_CACHE_HOME/thumbnails`, Linux only), Homebrew download cache (`~/Library/Caches/Homebrew`, macOS only, preserving installed formulae/casks), `uv`, `npm` (`$NPM_CONFIG_CACHE`, `~/.npm`, `$XDG_CACHE_HOME/npm`), `pnpm`, Yarn Classic/Berry (`~/Library/Caches/Yarn` on macOS, `$XDG_CACHE_HOME/yarn`, `~/.yarn/berry/cache`, `$XDG_DATA_HOME/yarn/berry/cache`), Cargo (`$CARGO_HOME/registry/{cache,src}`, `$CARGO_HOME/git`, preserving `$CARGO_HOME/bin`), Go (`$GOCACHE` defaulting to `~/Library/Caches/go-build` on macOS, `$GOPATH/pkg/mod/cache`), and `pip` caches.
  5. **System Logs & Temporary Files (`system_temp`)** — On Linux, checks `journalctl --disk-usage` and vacuums systemd journals (`--vacuum-size=200M`). Across Linux and macOS, cleans stale user-owned items in `/tmp`, `/var/tmp`, and macOS `$TMPDIR` (`/var/folders/...`) while protecting active Apple/session entries (`com.apple.*`, `TemporaryItems`, `Cleanup At Startup`, `ssh-`, `tmux-`, `systemd-private-`).
  6. **User Trash (`trash`)** — Scans and permanently empties the Freedesktop user Trash (`$XDG_DATA_HOME/Trash` or `~/.local/share/Trash`) on Linux, or `~/.Trash` on macOS (showing an actionable Full Disk Access notice if macOS TCC denies access).
- **Single-Binary Dual Mode:** Launches the native Iced GUI when invoked with no arguments (from a `.desktop` launcher on Linux or `BitJanitor.app` on macOS), or runs the CLI when invoked with subcommands/flags.
- **Headless CLI Build (`packages.cli` / `*-linux-musl` / `*-macos.tar.gz`):** Compiles with `--no-default-features` for servers and terminal-only workflows without GUI dependencies.

## Safety Guarantees

- **Never runs the GUI as `root`:** `bit-janitor` explicitly refuses to start the Iced interface under UID `0`.
- **Hard Path Guards:** Refuses direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, SIP-protected `/System/Library` and `/System/Applications`, system roots (`/`, `/root`, `/etc`, `/tmp`, `/System`, `/Library`, `/Applications`, `/Users`, `/Volumes`, `/private/*`, ...), `$HOME` itself, and protected user folders (`~/Library`, `~/Library/Caches`, `~/Documents`, `~/Desktop`, `~/Downloads`, etc.) with case-insensitive checks on macOS APFS. All store reclamation delegates to official Nix tools.
- **Single-Prompt Privilege Escalation:** Root-required actions across all selected modules are batched into at most **one** elevated invocation per clean run:
  - **Linux GUI:** Uses Polkit (`pkexec`) and provides actionable diagnostics if `pkexec` or a Polkit authentication agent is missing.
  - **macOS GUI:** Uses a single native macOS SecurityAgent prompt (`osascript ... with administrator privileges`, supporting Touch ID and password) with strict POSIX + AppleScript quoting and root-owned Nix `PATH` hygiene.
  - **CLI:** Supports `--elevator <auto|pkexec|osascript|sudo>` (default `auto`: runs directly when already `root`; uses `pkexec` in graphical Linux sessions when available, or `sudo` on macOS, headless/SSH sessions, and when `pkexec` is absent).
- **Dry-Run Support:** Both CLI (`--dry-run`) and GUI (`Dry-Run Preview`) inspect and report planned actions without mutating disk state or escalating privileges.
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

For GUI installs (`headless = false`), the module also sets `security.polkit.enable = lib.mkDefault true;` so `pkexec` elevation works out of the box.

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
  ditto -xk bit-janitor-v0.1.0-aarch64-macos.zip /Applications/
  # Optional: symlink CLI onto PATH
  sudo ln -sf /Applications/BitJanitor.app/Contents/MacOS/bit-janitor /usr/local/bin/bit-janitor
  ```
- **Headless CLI (`bit-janitor-cli-v*-macos.tar.gz`):**
  ```bash
  tar -xzf bit-janitor-cli-v0.1.0-aarch64-macos.tar.gz
  sudo install -m755 bit-janitor-cli-v0.1.0-aarch64-macos/bit-janitor /usr/local/bin/bit-janitor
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
  tar -xzf bit-janitor-v0.1.0-x86_64-linux.tar.gz
  cd bit-janitor-v0.1.0-x86_64-linux
  install -Dm755 bit-janitor ~/.local/bin/bit-janitor
  install -Dm644 bit-janitor.desktop ~/.local/share/applications/bit-janitor.desktop
  install -Dm644 bit-janitor.svg ~/.local/share/icons/hicolor/scalable/apps/bit-janitor.svg
  ```
- **Headless CLI (`*-linux-musl.tar.gz`, statically linked):** Zero runtime dependencies; works on any Linux distro including Alpine and minimal servers:
  ```bash
  tar -xzf bit-janitor-cli-v0.1.0-x86_64-linux-musl.tar.gz
  sudo install -Dm755 bit-janitor-cli-v0.1.0-x86_64-linux-musl/bit-janitor /usr/local/bin/bit-janitor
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

> **Tiling WMs (Hyprland, Sway, i3):** Graphical `pkexec` prompts require a running Polkit authentication agent (e.g., `hyprpolkitagent`, `polkit-gnome`, `lxpolkit`). If no agent is running, use the CLI with `bit-janitor clean --elevator sudo`.

## CLI Usage

```bash
# Scan all categories
bit-janitor scan

# Machine-readable JSON scan output
bit-janitor scan --json

# Preview cleanup keeping the newest 3 generations or anything newer than 14 days
bit-janitor clean --dry-run --keep 3 --days 14

# Clean specific modules non-interactively
bit-janitor clean -m dev_caches -m trash --yes

# Choose privilege escalation backend explicitly (default: auto)
bit-janitor clean --elevator sudo
bit-janitor clean --elevator pkexec      # Linux desktop
bit-janitor clean --elevator osascript   # macOS SecurityAgent prompt

# Opt in to container volume pruning and store hard-link deduplication
bit-janitor clean --include-volumes --optimise-store
```

## Architecture

See [docs/architecture.md](./docs/architecture.md), [ADR-0001](./docs/adr/0001-initial-architecture.md), [ADR-0002](./docs/adr/0002-cross-distro-linux-and-privilege-escalation.md), and [ADR-0003](./docs/adr/0003-macos-support-and-cross-platform-privileges.md):

- `src/core/` (`bit_janitor::core`) — Decoupled cleaning engine, `CleanerModule` trait, `CommandRunner` abstraction (`SystemCommandRunner` + `MockCommandRunner`), safety guards, and all 6 cleaner modules.
- `src/cli/` (`bit_janitor::cli`) — `clap` CLI and human/JSON formatters.
- `src/gui/` (`bit_janitor::gui`, feature `gui`) — Iced 0.14 dark-mode GUI with async `tokio` scanning/cleaning, category cards, item inspection views, confirmation modal, and collapsible execution log drawer.

## Development

```bash
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo clippy --all-targets --no-default-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
```

## License

[MIT](./LICENSE)
