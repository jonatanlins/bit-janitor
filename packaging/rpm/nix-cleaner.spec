# RPM spec targeting Fedora COPR and openSUSE OBS.
# Default build produces the full GUI + CLI package (`nix-cleaner`).
# Pass `--without gui` to build the headless server package (`nix-cleaner-cli`).
# Pass `--with vendor` with Source1 (`nix-cleaner-%{version}-vendor.tar.xz`) for offline OBS/COPR builds.
%bcond_without gui
%bcond_with vendor

%if %{with gui}
Name:           nix-cleaner
%else
Name:           nix-cleaner-cli
%endif
Version:        0.1.0
Release:        1%{?dist}
Summary:        Nix-first disk-cleaning and maintenance application for NixOS and Linux

License:        MIT
URL:            https://github.com/jonatanlins/nix-cleaner
Source0:        %{url}/archive/refs/tags/v%{version}/nix-cleaner-%{version}.tar.gz
%if %{with vendor}
Source1:        nix-cleaner-%{version}-vendor.tar.xz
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
Conflicts:      nix-cleaner-cli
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
Conflicts:      nix-cleaner
Recommends:     sudo
%endif

%description
Nix Cleaner is a Nix-first disk-cleaning and system maintenance utility written
in Rust for NixOS and general Linux distributions (Fedora, openSUSE, Arch,
Ubuntu, and others). It inspects and cleans NixOS/Home Manager generations,
orphan Nix GC roots, Docker/Podman artifacts, XDG/developer caches, systemd
journals and stale temporary files, and user Trash.

%prep
%autosetup -n nix-cleaner-%{version}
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
desktop-file-validate assets/nix-cleaner.desktop
%else
%if %{with vendor}
cargo test --frozen --no-default-features
%else
cargo test --locked --no-default-features
%endif
%endif

%install
install -Dm755 target/release/nix-cleaner %{buildroot}%{_bindir}/nix-cleaner
%if %{with gui}
install -Dm644 assets/nix-cleaner.desktop %{buildroot}%{_datadir}/applications/nix-cleaner.desktop
install -Dm644 assets/nix-cleaner.svg %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/nix-cleaner.svg
%endif

%files
%license LICENSE
%doc README.md
%{_bindir}/nix-cleaner
%if %{with gui}
%{_datadir}/applications/nix-cleaner.desktop
%{_datadir}/icons/hicolor/scalable/apps/nix-cleaner.svg
%endif

%changelog
* Wed Dec 09 2026 Jonatan Lins <https://github.com/jonatanlins> - 0.1.0-1
- Initial cross-distro RPM packaging for GUI and headless CLI builds
