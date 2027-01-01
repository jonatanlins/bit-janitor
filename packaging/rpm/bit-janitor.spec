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
Version:        0.6.0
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

%global cargo_lock_flag %{?with_vendor:--frozen}%{!?with_vendor:--locked}
%global cargo_feature_flags %{!?with_gui:--no-default-features}

BuildRequires:  cargo
BuildRequires:  rust >= 1.90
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
cargo build --release %{cargo_lock_flag} %{cargo_feature_flags}

%check
cargo test --release %{cargo_lock_flag} %{cargo_feature_flags}
%if %{with gui}
desktop-file-validate assets/bit-janitor.desktop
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
%license assets/fonts/OFL-Inter.txt
%license assets/fonts/OFL-IBM-Plex.txt
%endif
%doc README.md
%{_bindir}/bit-janitor
%if %{with gui}
%{_datadir}/applications/bit-janitor.desktop
%{_datadir}/icons/hicolor/scalable/apps/bit-janitor.svg
%endif

%changelog
* Sun Dec 27 2026 Jonatan Lins <https://github.com/jonatanlins> - 0.4.0-1
- Sync RPM spec with 0.4.0, raise minimum Rust version to 1.90, and streamline cargo flags

* Wed Dec 09 2026 Jonatan Lins <https://github.com/jonatanlins> - 0.1.0-1
- Initial cross-distro RPM packaging for GUI and headless CLI builds
