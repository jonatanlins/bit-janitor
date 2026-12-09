# Nix Cleaner

> An open-source (MIT) disk-cleaning and maintenance application specialized for **NixOS**, written 100% in **Rust** with an **Iced** GUI and a built-in `clap` CLI.

## Features

- **Six NixOS-focused cleaning modules:**
  1. **NixOS & Home Manager Generations (`generations`)** — Lists old system (`/nix/var/nix/profiles/system-*-link`) and Home Manager (`~/.local/state/nix/profiles/home-manager-*-link`) generations, protects the active generation, supports retention rules (`--keep <N>`, `--days <N>`), runs `nix-collect-garbage`, and refreshes the boot menu via `/run/current-system/bin/switch-to-configuration boot`.
  2. **Nix Store & Orphan GC Roots (`nix_store`)** — Scans `$HOME` (configurable `--depth`, default `4`) for forgotten `result*` symlinks pointing to `/nix/store/*`, runs `nix-collect-garbage`, and supports optional `nix store optimise` hard-link deduplication.
  3. **Containers (`containers`)** — Detects Docker and/or Podman, estimates reclaimable space from unused images, stopped containers, and build cache, and keeps volume pruning strictly opt-in (`Caution`).
  4. **Developer & User Caches (`dev_caches`)** — Measures and clears `~/.cache/nix`, `~/.cache/thumbnails`, `uv`, `npm`, `pnpm`, Yarn Classic/Berry (`~/.cache/yarn`, `~/.yarn/berry/cache`, `~/.local/share/yarn/berry/cache`), Cargo (`~/.cargo/registry/{cache,src}`, `~/.cargo/git`, preserving `~/.cargo/bin`), Go, and `pip` caches.
  5. **System Logs & Temporary Files (`system_temp`)** — Checks `journalctl --disk-usage` and vacuums systemd journals (`--vacuum-size=200M`), plus cleans stale user-owned items in `/tmp` and `/var/tmp`.
  6. **User Trash (`trash`)** — Scans and permanently empties the Freedesktop user Trash directory (`$XDG_DATA_HOME/Trash` or `~/.local/share/Trash`).
- **Single-Binary Dual Mode:** Launches the native Iced GUI when invoked with no arguments (e.g. from an application launcher), or runs the CLI when invoked with subcommands/flags.
- **Headless CLI Build (`packages.cli`):** Compiles with `--no-default-features` for NixOS servers without GUI dependencies.

## Safety Guarantees

- **Never runs the GUI as `root`:** `nix-cleaner` explicitly refuses to start the Iced interface under UID `0`.
- **Never deletes inside `/nix/store` directly:** Hard path guards forbid direct deletion under `/nix/store` and `/nix/var/nix/profiles`; all store reclamation delegates to official Nix tools (`nix-collect-garbage`, `nix-env --delete-generations`, `nix store optimise`).
- **Single-Prompt Polkit (`pkexec`):** Root-required actions across all selected modules are batched into at most **one** `pkexec` prompt per clean run.
- **Dry-Run Support:** Both CLI (`--dry-run`) and GUI (`Dry-Run Preview`) inspect and report planned actions without mutating disk state or invoking `pkexec`.

## NixOS Flake Installation

### Run Directly

```bash
# GUI + CLI
nix run github:jonatanlins/nix-cleaner

# Headless CLI only
nix run github:jonatanlins/nix-cleaner#cli -- scan
```

### Add to Your NixOS Flake Configuration

#### Option 1: NixOS Module (Recommended)

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-cleaner = {
      url = "github:jonatanlins/nix-cleaner";
      # Optional: reuse your system's nixpkgs pin on nixos-unstable
      # inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nix-cleaner, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        nix-cleaner.nixosModules.default
        {
          programs.nix-cleaner.enable = true;
          # Or for headless servers:
          # programs.nix-cleaner.headless = true;
        }
      ];
    };
  };
}
```

For GUI installs (`headless = false`), the module also sets `security.polkit.enable = lib.mkDefault true;` so `pkexec` elevation works out of the box.

#### Option 2: Overlay (`pkgs.nix-cleaner` / Home Manager)

Register `nix-cleaner.overlays.default` once, then reference `nix-cleaner` or `nix-cleaner-cli` directly from `pkgs` (including in Home Manager via `home.packages = with pkgs; [ nix-cleaner ];`):

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nix-cleaner.url = "github:jonatanlins/nix-cleaner";
  };

  outputs = { self, nixpkgs, nix-cleaner, ... }: {
    nixosConfigurations.my-host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        ({ pkgs, ... }: {
          nixpkgs.overlays = [ nix-cleaner.overlays.default ];
          environment.systemPackages = with pkgs; [
            nix-cleaner
            # Or for headless servers:
            # nix-cleaner-cli
          ];
        })
      ];
    };
  };
}
```

#### Option 3: Direct Package Reference

If you prefer not to import a module or overlay, reference the package output directly:

```nix
environment.systemPackages = [
  nix-cleaner.packages.${pkgs.stdenv.hostPlatform.system}.nix-cleaner # or .default
  # Or for headless servers:
  # nix-cleaner.packages.${pkgs.stdenv.hostPlatform.system}.nix-cleaner-cli # or .cli
];
```

## CLI Usage

```bash
# Scan all categories
nix-cleaner scan

# Machine-readable JSON scan output
nix-cleaner scan --json

# Preview cleanup keeping the newest 3 generations or anything newer than 14 days
nix-cleaner clean --dry-run --keep 3 --days 14

# Clean specific modules non-interactively
nix-cleaner clean -m dev_caches -m nix_store --yes

# Opt in to container volume pruning and store hard-link deduplication
nix-cleaner clean --include-volumes --optimise-store
```

## Architecture

See [docs/architecture.md](./docs/architecture.md) and [docs/adr/0001-initial-architecture.md](./docs/adr/0001-initial-architecture.md):

- `src/core/` (`nix_cleaner::core`) — Decoupled cleaning engine, `CleanerModule` trait, `CommandRunner` abstraction (`SystemCommandRunner` + `MockCommandRunner`), safety guards, and all 6 cleaner modules.
- `src/cli/` (`nix_cleaner::cli`) — `clap` CLI and human/JSON formatters.
- `src/gui/` (`nix_cleaner::gui`, feature `gui`) — Iced 0.14 dark-mode GUI with async `tokio` scanning/cleaning, category cards, item inspection views, confirmation modal, and collapsible execution log drawer.

## Development

```bash
nix develop --command cargo fmt --all -- --check
nix develop --command cargo clippy --all-targets --all-features -- -D warnings
nix develop --command cargo test --all-features
nix develop --command cargo test --no-default-features
nix flake check --print-build-logs
```

## License

[MIT](./LICENSE)
