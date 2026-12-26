# RPM spec targeting Fedora COPR and openSUSE OBS.
# Default build produces the full GUI + CLI package (`bit-janitor`).
# Pass `--without gui` to build the headless server package (`bit-janitor-cli`).
# Pass `--with vendor` with Source1 (`bit-janitor-%{version}-vendor.tar.xz`) for offline OBS/COPR builds.
%bcond_without gui
%bcond_with vendor

%if %{with gui}
Name:           bit-janitor
%else
Name:           bit-janitor-cli
%endif
# x-release-please-start-version
Version:        0.3.0
# x-release-please-end
Release:        1%{?dist}
Summary:        Nix-first multi-OS disk-cleaning and maintenance application for NixOS, Fedora, openSUSE, and Linux

%if %{with gui}
License:        MIT AND OFL-1.1
%else
License:        MIT
%endif
URL:            https://github.com/jonatanlins/bit-janitor
Source0:        %{url}/archive/refs/tags/v%{version}/bit-janitor-%{version}.tar.gz
%if %{with vendor}
Source1:        bit-janitor-%{version}-vendor.tar.xz
%endif

BuildRequires:  cargo
BuildRequires:  rust >= 1.85
%if %{with gui}
BuildRequires:  desktop-file-utils
BuildRequires:  pkgconfig(expat)
BuildRequires:  pkgconfig(fontconfig)
BuildRequires:  pkgconfig(freetype2)
BuildRequires:  pkgconfig(gl)
BuildRequires:  pkgconfig(vulkan)
BuildRequires:  pkgconfig(wayland-client)
BuildRequires:  pkgconfig(x11)
BuildRequires:  pkgconfig(xcb)
BuildRequires:  pkgconfig(xcursor)
BuildRequires:  pkgconfig(xi)
BuildRequires:  pkgconfig(xkbcommon)
BuildRequires:  pkgconfig(xrandr)
%endif

%if %{with gui}
Requires:       hicolor-icon-theme
Conflicts:      bit-janitor-cli
Recommends:     polkit
Recommends:     sudo
%if 0%{?suse_version}
Recommends:     libwayland-client0
Recommends:     libxkbcommon0
Recommends:     libvulkan1
%else
Recommends:     wayland-libs-client
Recommends:     libxkbcommon
Recommends:     vulkan-loader
%endif
%else
Conflicts:      bit-janitor
Recommends:     sudo
%endif

%description
BitJanitor is a Nix-first multi-OS disk-cleaning and system maintenance utility
written in Rust for NixOS, Fedora (DNF4/DNF5/rpm-ostree), openSUSE Tumbleweed
(Zypper and Btrfs Snapper snapshots), Arch Linux, Ubuntu/Debian, and macOS. It
inspects and safely cleans native package/snapshot caches, Flatpak runtimes,
systemd coredumps and journals, NixOS/Home Manager generations and orphan GC
roots, Docker/Podman artifacts, developer caches, temp files, and user Trash.

%prep
%autosetup -n bit-janitor-%{version}
%if %{with vendor}
tar -xf %{SOURCE1}
mkdir -p .cargo
cat > .cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
EOF
%endif

%build
%if %{with gui}
%if %{with vendor}
cargo build --frozen --release
%else
cargo build --locked --release
%endif
%else
%if %{with vendor}
cargo build --frozen --release --no-default-features
%else
cargo build --locked --release --no-default-features
%endif
%endif

%check
%if %{with gui}
%if %{with vendor}
cargo test --frozen
%else
cargo test --locked
%endif
desktop-file-validate assets/bit-janitor.desktop
%else
%if %{with vendor}
cargo test --frozen --no-default-features
%else
cargo test --locked --no-default-features
%endif
%endif

%install
install -Dm755 target/release/bit-janitor %{buildroot}%{_bindir}/bit-janitor
%if %{with gui}
install -Dm644 assets/bit-janitor.desktop %{buildroot}%{_datadir}/applications/bit-janitor.desktop
install -Dm644 assets/bit-janitor.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/bit-janitor.svg
%endif

%files
%license LICENSE
%if %{with gui}
%license assets/fonts/OFL-IBM-Plex.txt
%endif
%doc README.md
%{_bindir}/bit-janitor
%if %{with gui}
%{_datadir}/applications/bit-janitor.desktop
%{_datadir}/icons/hicolor/scalable/apps/bit-janitor.svg
%endif

%changelog
* Wed Dec 09 2026 Jonatan Lins <https://github.com/jonatanlins> - 0.1.0-1
- Initial cross-distro RPM packaging for GUI and headless CLI builds
