# Installation

Jump to your platform: [NixOS, `nix-darwin`, and Nix](#nixos-nix-darwin-and-nix) · [macOS (without Nix)](#macos-without-nix) · [Linux (non-NixOS)](#linux-non-nixos).

## NixOS, `nix-darwin`, and Nix

### Run directly

```sh
# GUI + CLI
nix run github:jonatanlins/bit-janitor

# Headless CLI only
nix run github:jonatanlins/bit-janitor#cli -- scan
```

The flake follows `main`, which is always the latest version. Nix builds append the commit to the version, so `bit-janitor --version` prints e.g. `0.5.0+b515f30`: commit `b515f30`, with `0.5.0` as the crate version. Prebuilt release binaries print only `0.5.0`.

### NixOS module (recommended)

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    bit-janitor.url = "github:jonatanlins/bit-janitor";
    # Optional: reuse your system's nixpkgs pin on nixos-unstable
    # bit-janitor.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs = { nixpkgs, bit-janitor, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        bit-janitor.nixosModules.default
        {
          programs.bit-janitor.enable = true;
          # For headless servers:
          # programs.bit-janitor.headless = true;
        }
      ];
    };
  };
}
```

For GUI installs (`headless = false`), the module sets `security.polkit.enable = lib.mkDefault true;` so SUID-free systemd `run0` works without enabling `security.polkit.enablePkexecWrapper`.

### `nix-darwin` module (macOS)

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

  outputs = { nixpkgs, nix-darwin, bit-janitor, ... }: {
    darwinConfigurations.my-mac = nix-darwin.lib.darwinSystem {
      system = "aarch64-darwin";
      modules = [
        bit-janitor.darwinModules.default
        {
          programs.bit-janitor.enable = true;
          # For CLI only:
          # programs.bit-janitor.headless = true;
        }
      ];
    };
  };
}
```

> **Intel Macs (`x86_64-darwin`) with Nix:** Nixpkgs 26.11 (`nixos-unstable`) dropped `x86_64-darwin` evaluation. Use `nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin"` with `bit-janitor.inputs.nixpkgs.follows = "nixpkgs"`, or install a prebuilt Intel `.zip` archive below.

### Overlay or direct package

Add `bit-janitor.overlays.default` to `nixpkgs.overlays` to expose `pkgs.bit-janitor` and `pkgs.bit-janitor-cli` (works in NixOS, `nix-darwin`, and Home Manager):

```nix
nixpkgs.overlays = [ bit-janitor.overlays.default ];
environment.systemPackages = [ pkgs.bit-janitor ]; # or pkgs.bit-janitor-cli
```

Or reference the flake output directly:

```nix
environment.systemPackages = [
  bit-janitor.packages.${pkgs.stdenv.hostPlatform.system}.default # or .cli
];
```

## macOS (without Nix)

Supported on Apple Silicon (`aarch64-darwin`) and Intel (`x86_64-darwin`) Macs running macOS 13 (Ventura) or newer.

### Release archives

Download the matching archive from [GitHub Releases](https://github.com/jonatanlins/bit-janitor/releases):

- **GUI + CLI (`bit-janitor-v<version>-<arch>-macos.zip`):**
  ```sh
  ditto -xk bit-janitor-v<version>-aarch64-macos.zip /Applications/
  # Optional: add CLI to PATH
  sudo ln -sf /Applications/BitJanitor.app/Contents/MacOS/bit-janitor /usr/local/bin/bit-janitor
  ```
- **Headless CLI (`bit-janitor-cli-v<version>-<arch>-macos.tar.gz`):**
  ```sh
  tar -xzf bit-janitor-cli-v<version>-aarch64-macos.tar.gz
  sudo install -m755 bit-janitor-cli-v<version>-aarch64-macos/bit-janitor /usr/local/bin/bit-janitor
  ```

**macOS notes:**

- **Gatekeeper (unsigned/ad-hoc builds):** Allow the app under **System Settings → Privacy & Security**, or run `xattr -dr com.apple.quarantine /Applications/BitJanitor.app`.
- **Full Disk Access (optional, for `~/.Trash`):** Without Full Disk Access, `trash` is marked unavailable with instructions while all other modules run normally.

### Homebrew templates

- GUI + CLI Cask: [`packaging/homebrew/Casks/bit-janitor.rb`](../packaging/homebrew/Casks/bit-janitor.rb)
- Headless CLI Formula: [`packaging/homebrew/Formula/bit-janitor-cli.rb`](../packaging/homebrew/Formula/bit-janitor-cli.rb)

### Build from source

Install Rust 1.90+ and Xcode Command Line Tools (`xcode-select --install`):

```sh
cargo build --release --locked
# Headless CLI only:
cargo build --release --locked --no-default-features
```

To assemble `BitJanitor.app` locally, install `librsvg` (`brew install librsvg`) and use [`packaging/macos/package-app.sh`](../packaging/macos/package-app.sh) (which invokes [`packaging/macos/make-icns.sh`](../packaging/macos/make-icns.sh) with [`packaging/macos/Info.plist`](../packaging/macos/Info.plist)).

## Linux (non-NixOS)

Works on Fedora, openSUSE Tumbleweed, Arch Linux, Ubuntu, Debian, and other distributions (with or without standalone Nix or Home Manager).

> **Why no Flatpak?** BitJanitor needs direct host access to `/nix/store`, systemd journals, Docker/Podman sockets, host Polkit, and `$HOME` caches. Breaking those out of a Flatpak sandbox defeats isolation and breaks privilege escalation.

### Release tarballs

Download the matching archive from [GitHub Releases](https://github.com/jonatanlins/bit-janitor/releases):

- **GUI + CLI (`bit-janitor-v<version>-<arch>-linux.tar.gz`, glibc `2.35+`):**
  ```sh
  tar -xzf bit-janitor-v<version>-x86_64-linux.tar.gz
  cd bit-janitor-v<version>-x86_64-linux
  install -Dm755 bit-janitor ~/.local/bin/bit-janitor
  install -Dm644 bit-janitor.desktop ~/.local/share/applications/bit-janitor.desktop
  install -Dm644 bit-janitor.svg ~/.local/share/icons/hicolor/scalable/apps/bit-janitor.svg
  ```
- **Headless CLI (`bit-janitor-cli-v<version>-<arch>-linux-musl.tar.gz`, static musl):**
  ```sh
  tar -xzf bit-janitor-cli-v<version>-x86_64-linux-musl.tar.gz
  sudo install -Dm755 bit-janitor-cli-v<version>-x86_64-linux-musl/bit-janitor /usr/local/bin/bit-janitor
  ```

### Arch Linux (AUR templates)

- GUI + CLI: [`packaging/aur/PKGBUILD`](../packaging/aur/PKGBUILD) (`makepkg -si`)
- Headless CLI: [`packaging/aur/cli/PKGBUILD`](../packaging/aur/cli/PKGBUILD) (`makepkg -si`)

### Fedora & openSUSE (RPM spec)

Using [`packaging/rpm/bit-janitor.spec`](../packaging/rpm/bit-janitor.spec):

```sh
rpmbuild -ba packaging/rpm/bit-janitor.spec                # GUI + CLI
rpmbuild -ba --without gui packaging/rpm/bit-janitor.spec  # Headless CLI
```

### Build from source

Install Rust 1.90+ and, for GUI builds, Wayland/X11/OpenGL/Vulkan development headers:

- **Fedora:** `sudo dnf install cargo rust pkgconf-pkg-config wayland-devel libxkbcommon-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel libxcb-devel mesa-libGL-devel vulkan-loader-devel fontconfig-devel freetype-devel expat-devel`
- **openSUSE Tumbleweed:** `sudo zypper install cargo rust pkg-config wayland-devel libxkbcommon-devel libX11-devel libXcursor-devel libXrandr-devel libXi-devel libxcb-devel Mesa-libGL-devel vulkan-devel fontconfig-devel freetype2-devel libexpat-devel`
- **Arch Linux:** `sudo pacman -S rust pkgconf wayland libxkbcommon libx11 libxcursor libxrandr libxi libxcb libglvnd vulkan-icd-loader fontconfig freetype2 expat`
- **Ubuntu / Debian:** `sudo apt install cargo pkg-config libwayland-dev libxkbcommon-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev libxcb1-dev libgl1-mesa-dev libvulkan-dev libfontconfig1-dev libfreetype-dev libexpat1-dev`

Then build and install:

```sh
cargo build --release --locked
install -Dm755 target/release/bit-janitor ~/.local/bin/bit-janitor
install -Dm644 assets/bit-janitor.desktop ~/.local/share/applications/bit-janitor.desktop
install -Dm644 assets/bit-janitor.svg ~/.local/share/icons/hicolor/scalable/apps/bit-janitor.svg

# Headless CLI only (requires only Rust):
cargo build --release --locked --no-default-features
```

> **Tiling WMs (Hyprland, Sway, i3):** Graphical Polkit prompts (`run0` / `pkexec`) require a running authentication agent (such as `hyprpolkitagent`, `polkit-kde-authentication-agent-1`, `polkit-gnome`, or `lxpolkit`). Without one, use `bit-janitor clean --elevator sudo`.
