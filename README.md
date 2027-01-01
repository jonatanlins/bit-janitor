<a id="readme-top"></a>

<!-- PROJECT SHIELDS -->
[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![MIT License][license-shield]][license-url]

<!-- PROJECT LOGO -->
<br />
<div align="center">
  <a href="https://github.com/jonatanlins/bit-janitor">
    <img src="assets/bit-janitor.svg" alt="BitJanitor logo" width="80" height="80">
  </a>

  <h3 align="center">BitJanitor</h3>

  <p align="center">
    A Nix-first disk cleaner and maintenance tool for NixOS, Linux, and macOS.
    <br />
    <a href="docs/README.md"><strong>Explore the docs »</strong></a>
    <br />
    <br />
    <a href="https://github.com/jonatanlins/bit-janitor/releases">Releases</a>
    &middot;
    <a href="https://github.com/jonatanlins/bit-janitor/issues/new?labels=bug&template=bug-report.md">Report Bug</a>
    &middot;
    <a href="https://github.com/jonatanlins/bit-janitor/issues/new?labels=enhancement&template=feature-request.md">Request Feature</a>
  </p>

  <img src="assets/screenshot.png" alt="BitJanitor Basic clean page with junk to remove and a disk usage chart" width="860">
</div>

<!-- TABLE OF CONTENTS -->
<details>
  <summary>Table of Contents</summary>
  <ol>
    <li>
      <a href="#about-the-project">About The Project</a>
      <ul>
        <li><a href="#built-with">Built With</a></li>
      </ul>
    </li>
    <li>
      <a href="#getting-started">Getting Started</a>
      <ul>
        <li><a href="#prerequisites">Prerequisites</a></li>
        <li><a href="#installation">Installation</a></li>
      </ul>
    </li>
    <li><a href="#usage">Usage</a></li>
    <li><a href="#safety">Safety</a></li>
    <li><a href="#documentation">Documentation</a></li>
    <li><a href="#roadmap">Roadmap</a></li>
    <li><a href="#contributing">Contributing</a></li>
    <li><a href="#license">License</a></li>
    <li><a href="#contact">Contact</a></li>
    <li><a href="#acknowledgments">Acknowledgments</a></li>
  </ol>
</details>

<!-- ABOUT THE PROJECT -->
## About The Project

BitJanitor helps you inspect and reclaim disk space safely across **NixOS**, **Linux** (Fedora, Arch, openSUSE, Ubuntu, Debian), and **macOS**. One Rust binary provides both a native **Iced** desktop GUI and a scriptable **`clap`** CLI.

- **Capability-aware modules** — Detects your OS, distro, and installed tools so only relevant cleaners appear by default. See the [module catalog](docs/modules.md).
- **Read-only Disk Analyzer** — Inspects ranked directory and file entries plus observational space insights in both the GUI (**Disk Analyzer**, with interactive drill-down and largest-files view) and CLI (`bit-janitor analyze`) without modifying files or advising deletion.
- **Dual mode & headless build** — Launches the GUI with no arguments, runs the CLI with subcommands, or compiles without GUI dependencies (`--no-default-features`).
- **Delegate, don't hack** — Calls official tools (`nix-collect-garbage`, `paccache`, `dnf`, `zypper`, `snapper`, `flatpak`, `brew`, `tmutil`) instead of deleting protected store or package files directly.
- **Unattended scheduled clean** — Configure recurring, non-root background cleans from the GUI or `bit-janitor schedule`, backed by native OS schedulers (`systemd` user timers with `crontab` fallback on Linux, `launchd` agents on macOS).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

### Built With

* [![Rust][Rust-shield]][Rust-url]
* [![Iced][Iced-shield]][Iced-url]
* [![clap][clap-shield]][clap-url]
* [![Nix][Nix-shield]][Nix-url]

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- GETTING STARTED -->
## Getting Started

### Prerequisites

Choose the option that matches your machine:

- **Nix** (recommended on NixOS, `nix-darwin`, or Linux/macOS with flakes enabled)
- **Prebuilt binaries** from [GitHub Releases](https://github.com/jonatanlins/bit-janitor/releases) (Linux `x86_64`/`aarch64`, macOS 13+)
- **Rust 1.90+** if building from source

### Installation

Run directly with Nix:

```sh
# GUI + CLI
nix run github:jonatanlins/bit-janitor

# Headless CLI only
nix run github:jonatanlins/bit-janitor#cli -- scan
```

For **NixOS / `nix-darwin` flake modules**, **overlays**, **macOS `.zip` / Homebrew**, **Linux tarballs / AUR / RPM**, and **building from source**, see the [Installation guide](docs/installation.md).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- USAGE EXAMPLES -->
## Usage

Launch the desktop GUI by running `bit-janitor` with no arguments (or open **BitJanitor** from your app launcher). Use **Basic clean** for low-risk junk such as caches and trash, **Advanced clean** to review medium- and high-risk items one by one, or **Disk Analyzer** for interactive, strictly read-only directory drill-down (`Disk Size` vs `Apparent` toggle, breakdown bar, observational insights, and `Copy path` / `Open folder` helpers).

Common CLI commands:

```sh
# List cleaner modules detected on this host
bit-janitor modules

# Scan reclaimable space
bit-janitor scan

# Preview cleanup without changing anything
bit-janitor clean --dry-run --keep 3 --days 14

# Clean specific modules non-interactively
bit-janitor clean -m dev_caches -m trash --yes

# Analyze disk usage by directory (strictly read-only; defaults to $HOME)
bit-janitor analyze --top 15 --depth 1 --min-percent 1.0
bit-janitor analyze ~ --apparent-size --cross-devices --exclude-hidden --json

# Enable a weekly unattended safe clean on Sundays at 03:00
bit-janitor schedule set --enabled true --frequency weekly --weekday sun --time 03:00 --profile safe
```

`bit-janitor analyze` is strictly informational and read-only: it never deletes files and never tells you what to delete—use the metrics and insights to inspect directories manually outside BitJanitor. See the [CLI reference](docs/cli.md) for all `analyze` flags, JSON output, opt-in flags, scheduled clean commands, and privilege escalation options.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- SAFETY -->
## Safety

- **No root GUI:** Refuses to launch the Iced interface under UID `0`.
- **Hard path guards:** Blocks direct deletion inside `/nix/store`, `/nix/var/nix/profiles`, package databases, macOS SIP paths, and `$HOME`.
- **One prompt per run:** Groups root tasks into a single elevated batch (`run0` or setuid `pkexec` on Linux, `osascript` on macOS, `sudo` on CLI). One failing task never aborts unrelated modules.
- **Dry-run preview:** `bit-janitor clean --dry-run` reports planned actions without modifying disk state or asking for privileges.
- **Read-only Disk Analyzer:** Both the GUI **Disk Analyzer** view and `bit-janitor analyze` are strictly informational—they expose no delete controls, make zero filesystem changes, and never suggest deleting files.
- **Unprivileged scheduled runs:** Unattended background cleans never prompt for or execute root actions; root-only system tasks stay manual.

Read the full details in [Safety & privilege escalation](docs/safety.md).

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- DOCUMENTATION -->
## Documentation

| Guide | What it covers |
| :--- | :--- |
| [Installation](docs/installation.md) | NixOS, `nix-darwin`, overlay, macOS, Linux, AUR, RPM, and source builds |
| [Cleaner Modules](docs/modules.md) | All 16 modules, platform detection, and opt-in targets |
| [CLI Reference](docs/cli.md) | Subcommands, flags, opt-ins, scheduled clean, and `--elevator` backends |
| [Safety](docs/safety.md) | Path guards, privilege escalation, unattended schedules, and macOS APFS reporting |
| [Architecture](docs/architecture.md) | Module boundaries, packaging layout, and [ADRs](docs/adr/README.md) |
| [Contributing](CONTRIBUTING.md) | Dev shell, verification checks, PR workflow, and releases |

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- ROADMAP -->
## Roadmap

- [x] Capability-aware engine with 16 modules across NixOS, Linux, and macOS
- [x] Native Iced desktop GUI and headless CLI (`--no-default-features`)
- [x] Single-prompt resilient privilege escalation (`run0`, `pkexec`, `osascript`, `sudo`)
- [x] Disk Space & Large File Analyzer (strictly read-only breakdown)
- [x] Scheduled Clean (`systemd` user timers with `crontab` fallback on Linux, `launchd` agents on macOS; GUI and `bit-janitor schedule` CLI)

See the [open issues](https://github.com/jonatanlins/bit-janitor/issues) for proposed features and known issues.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTRIBUTING -->
## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the dev shell, checks, and release workflow.

1. Fork the project
2. Create a [Conventional Branch](https://conventionalbranch.org/) off `main` (e.g., `feature/my-change` or `fix/my-bug`)
3. Run the checks in [CONTRIBUTING.md](CONTRIBUTING.md)
4. Commit using [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) (e.g., `feat(core): add cleaner`)
5. Push your branch and open a Pull Request against `main`

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- LICENSE -->
## License

Distributed under the MIT License. See [`LICENSE`](LICENSE) for more information.

GUI builds also bundle static [Inter](assets/fonts/OFL-Inter.txt) and [IBM Plex Mono](assets/fonts/OFL-IBM-Plex.txt) fonts under the SIL Open Font License 1.1.

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- CONTACT -->
## Contact

Jonatan Lins - [contact@jonatanlins.com](mailto:contact@jonatanlins.com) - [jonatanlins.com](https://jonatanlins.com/)

Project Link: [https://github.com/jonatanlins/bit-janitor](https://github.com/jonatanlins/bit-janitor)

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- ACKNOWLEDGMENTS -->
## Acknowledgments

* [Iced](https://iced.rs/) — Cross-platform GUI library for Rust
* [clap](https://docs.rs/clap/latest/clap/) — Command-line argument parser
* [Inter](assets/fonts/OFL-Inter.txt) and [IBM Plex Mono](assets/fonts/OFL-IBM-Plex.txt) — Bundled fonts (SIL OFL-1.1)
* [Best-README-Template](https://github.com/othneildrew/Best-README-Template) — README structure

<p align="right">(<a href="#readme-top">back to top</a>)</p>

<!-- MARKDOWN LINKS & IMAGES -->
[forks-shield]: https://img.shields.io/github/forks/jonatanlins/bit-janitor.svg?style=for-the-badge
[forks-url]: https://github.com/jonatanlins/bit-janitor/network/members
[stars-shield]: https://img.shields.io/github/stars/jonatanlins/bit-janitor.svg?style=for-the-badge
[stars-url]: https://github.com/jonatanlins/bit-janitor/stargazers
[issues-shield]: https://img.shields.io/github/issues/jonatanlins/bit-janitor.svg?style=for-the-badge
[issues-url]: https://github.com/jonatanlins/bit-janitor/issues
[license-shield]: https://img.shields.io/github/license/jonatanlins/bit-janitor.svg?style=for-the-badge
[license-url]: https://github.com/jonatanlins/bit-janitor/blob/main/LICENSE
[Rust-shield]: https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white
[Rust-url]: https://www.rust-lang.org/
[Iced-shield]: https://img.shields.io/badge/Iced-0.14-3B82F6?style=for-the-badge
[Iced-url]: https://iced.rs/
[clap-shield]: https://img.shields.io/badge/clap-4-22C55E?style=for-the-badge
[clap-url]: https://docs.rs/clap/latest/clap/
[Nix-shield]: https://img.shields.io/badge/Nix-5277C3?style=for-the-badge&logo=nixos&logoColor=white
[Nix-url]: https://nixos.org/
