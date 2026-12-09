# BitJanitor

> An open-source (MIT) Nix-first disk-cleaning and maintenance application for **NixOS** and **Linux**, written 100% in **Rust** with an **Iced** GUI and a built-in `clap` CLI.

## Features

- **Six modular cleaners (Nix-first, Linux-wide):**
  1. **NixOS & Home Manager Generations (`generations`)** — Lists old system (`/nix/var/nix/profiles/system-*-link`) and Home Manager (`$XDG_STATE_HOME/nix/profiles/home-manager-*-link` or legacy per-user profile) generations, protects the active generation, supports retention rules (`--keep <N>`, `--days <N>`), runs `nix-collect-garbage`, and refreshes the boot menu via `/run/current-system/bin/switch-to-configuration boot` on NixOS. Works unprivileged for standalone Home Manager on non-NixOS Linux, and gracefully reports `Unavailable` when neither NixOS nor Home Manager profiles exist.
  2. **Nix Store & Orphan GC Roots (`nix_store`)** — Scans `$HOME` (configurable `--depth`, default `4`) for forgotten `result*` symlinks pointing to `/nix/store/*`, runs `nix-collect-garbage`, and supports optional `nix store optimise` hard-link deduplication (works with both NixOS and standalone single-/multi-user Nix, or reports `Unavailable` when Nix is not installed).
  3. **Containers (`containers`)** — Detects Docker and/or Podman, estimates reclaimable space from unused images, stopped containers, and build cache, and keeps volume pruning strictly opt-in (`Caution`).
  4. **Developer & User Caches (`dev_caches`)** — Measures and clears Nix (`$XDG_CACHE_HOME/nix`), desktop thumbnails (`$XDG_CACHE_HOME/thumbnails`), `uv`, `npm` (`$NPM_CONFIG_CACHE`, `~/.npm`, `$XDG_CACHE_HOME/npm`), `pnpm`, Yarn Classic/Berry (`$XDG_CACHE_HOME/yarn`, `~/.yarn/berry/cache`, `$XDG_DATA_HOME/yarn/berry/cache`), Cargo (`$CARGO_HOME/registry/{cache,src}`, `$CARGO_HOME/git`, preserving `$CARGO_HOME/bin`), Go (`$GOCACHE`, `$GOPATH/pkg/mod/cache`), and `pip` caches.
  5. **System Logs & Temporary Files (`system_temp`)** — Checks `journalctl --disk-usage` and vacuums systemd journals (`--vacuum-size=200M`), plus cleans stale user-owned items in `/tmp` and `/var/tmp`.
  6. **User Trash (`trash`)** — Scans and permanently empties the Freedesktop user Trash directory (`$XDG_DATA_HOME/Trash` or `~/.local/share/Trash`).
- **Single-Binary Dual Mode:** Launches the native Iced GUI when invoked with no arguments (e.g. from an application launcher), or runs the CLI when invoked with subcommands/flags.
- **Headless CLI Build (`packages.cli` / `*-linux-musl`):** Compiles with `--no-default-features` for servers and minimal Linux installs without GUI dependencies.

## Safety Guarantees

- **Never runs the GUI as `root`:** `bit-janitor` explicitly refuses to start the Iced interface under UID `0`.
- **Hard Path Guards:** Refuses direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, system roots (`/`, `/root`, `/etc`, `/tmp`, ...), or `$HOME` itself (even if an environment variable such as `NPM_CONFIG_CACHE` is misconfigured). All store reclamation delegates to official Nix tools.
- **Single-Prompt Privilege Escalation:** Root-required actions across all selected modules are batched into at most **one** elevated invocation per clean run:
  - **GUI:** Always uses Polkit (`pkexec`) and provides actionable diagnostics if `pkexec` or a Polkit authentication agent is missing.
  - **CLI:** Supports `--elevator <auto|pkexec|sudo>` (default `auto`: runs directly when already `root`, uses `pkexec` in graphical sessions when available, or uses `sudo` in headless/SSH sessions and when `pkexec` is absent).
- **Dry-Run Support:** Both CLI (`--dry-run`) and GUI (`Dry-Run Preview`) inspect and report planned actions without mutating disk state or escalating privileges.

## NixOS & Nix Flake Installation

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

#### Option 2: Overlay (`pkgs.bit-janitor` / Home Manager)

Register `bit-janitor.overlays.default` once, then reference `bit-janitor` or `bit-janitor-cli` directly from `pkgs` (including in Home Manager via `home.packages = with pkgs; [ bit-janitor ];` on both NixOS and non-NixOS Linux):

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

#### Option 3: Direct Package Reference

```nix
environment.systemPackages = [
  bit-janitor.packages.${pkgs.stdenv.hostPlatform.system}.bit-janitor # or .default
  # Or for headless servers:
  # bit-janitor.packages.${pkgs.stdenv.hostPlatform.system}.bit-janitor-cli # or .cli
];
```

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

### Option 4: Build from Source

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
bit-janitor clean --elevator pkexec

# Opt in to container volume pruning and store hard-link deduplication
bit-janitor clean --include-volumes --optimise-store
```

## Architecture

See [docs/architecture.md](./docs/architecture.md), [ADR-0001](./docs/adr/0001-initial-architecture.md), and [ADR-0002](./docs/adr/0002-cross-distro-linux-and-privilege-escalation.md):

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
