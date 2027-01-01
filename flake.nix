{
  description = "BitJanitor — Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);
      version = cargoToml.package.version;
      edition = cargoToml.package.edition;

      # `main` and the latest release share the Cargo version, so packages also
      # carry the commit as SemVer build metadata (e.g. `0.5.0+b515f30`).
      # Sources without Git metadata (such as `path:` flakes) have no revision.
      shortRev = self.shortRev or self.dirtyShortRev or null;
      packageVersion = version + nixpkgs.lib.optionalString (shortRev != null) "+${shortRev}";

      supportedSystems = nixpkgs.lib.filter
        (system: builtins.elem system nixpkgs.lib.systems.flakeExposed)
        [
          "x86_64-linux"
          "aarch64-linux"
          "aarch64-darwin"
          "x86_64-darwin"
        ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;

      mkCleanSrc = lib:
        lib.cleanSourceWith {
          src = ./.;
          filter = path: _type:
            let
              baseName = baseNameOf (toString path);
            in
            !(baseName == "target"
              || baseName == ".git"
              || baseName == ".direnv"
              || baseName == "result"
              || lib.hasPrefix "result-" baseName);
        };

      mkGuiRuntimeLibs = pkgs:
        pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux (with pkgs; [
          wayland
          libxkbcommon
          libGL
          vulkan-loader
          libx11
          libxcursor
          libxrandr
          libxi
          libxcb
          fontconfig
          freetype
          expat
        ]);

      mkApp = pkg: {
        type = "app";
        program = "${pkg}/bin/bit-janitor";
      };

      mkPackages = pkgs:
        let
          lib = pkgs.lib;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          cleanSrc = mkCleanSrc lib;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;

          commonRustAttrs = {
            version = packageVersion;
            src = cleanSrc;
            cargoLock.lockFile = ./Cargo.lock;
            env.BIT_JANITOR_VERSION = packageVersion;

            # Fails the build if the binary does not report `packageVersion`.
            doInstallCheck = true;
            nativeInstallCheckInputs = [ pkgs.versionCheckHook ];
          };

          commonMeta = {
            homepage = "https://github.com/jonatanlins/bit-janitor";
            mainProgram = "bit-janitor";
            platforms = lib.platforms.linux ++ lib.platforms.darwin;
          };

          desktopItem = pkgs.makeDesktopItem {
            name = "bit-janitor";
            desktopName = "BitJanitor";
            genericName = "System & Nix Disk Cleaner";
            comment = "Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";
            exec = "bit-janitor";
            icon = "bit-janitor";
            terminal = false;
            categories = [ "System" ];
            keywords = [ "nix" "nixos" "linux" "macos" "cleaner" "garbage" "disk" ];
            startupWMClass = "bit-janitor";
          };

          bit-janitor = pkgs.rustPlatform.buildRustPackage (commonRustAttrs // {
            pname = "bit-janitor";

            nativeBuildInputs =
              lib.optionals isLinux (with pkgs; [ pkg-config makeWrapper copyDesktopItems ])
              ++ lib.optionals isDarwin (with pkgs; [ librsvg libicns ]);

            buildInputs = guiRuntimeLibs;
            desktopItems = lib.optionals isLinux [ desktopItem ];

            postInstall =
              if isLinux then ''
                install -Dm644 ${./assets/bit-janitor.svg} \
                  "$out/share/icons/hicolor/scalable/apps/bit-janitor.svg"
                wrapProgram "$out/bin/bit-janitor" \
                  --prefix LD_LIBRARY_PATH : "${lib.makeLibraryPath guiRuntimeLibs}"
              '' else if isDarwin then ''
                app="$out/Applications/BitJanitor.app/Contents"
                mkdir -p "$app/MacOS" "$app/Resources"
                mv "$out/bin/bit-janitor" "$app/MacOS/bit-janitor"
                ln -s ../Applications/BitJanitor.app/Contents/MacOS/bit-janitor "$out/bin/bit-janitor"
                cp ${./packaging/macos/Info.plist} "$app/Info.plist"
                sh ${./packaging/macos/make-icns.sh} \
                  ${./assets/bit-janitor.svg} \
                  "$app/Resources/BitJanitor.icns"
              '' else "";

            meta = commonMeta // {
              description = "Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";
              license = [ lib.licenses.mit lib.licenses.ofl ];
            };
          });

          bit-janitor-cli = pkgs.rustPlatform.buildRustPackage (commonRustAttrs // {
            pname = "bit-janitor-cli";
            buildNoDefaultFeatures = true;

            meta = commonMeta // {
              description = "Headless CLI for BitJanitor";
              license = lib.licenses.mit;
            };
          });
        in
        {
          inherit bit-janitor bit-janitor-cli;
          default = bit-janitor;
          cli = bit-janitor-cli;
        };

      mkSystemModule = { osLabel, enablePolkit ? false }:
        { config, lib, pkgs, ... }:
        let
          cfg = config.programs.bit-janitor;
          system = pkgs.stdenv.hostPlatform.system;
          pkgSet = self.packages.${system} or (mkPackages pkgs);
        in
        {
          options.programs.bit-janitor = {
            enable = lib.mkEnableOption "BitJanitor, a disk-cleaning and maintenance application for ${osLabel}";

            headless = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Install the headless CLI-only build without GUI dependencies.";
            };

            package = lib.mkOption {
              type = lib.types.package;
              default =
                if cfg.headless
                then pkgSet.bit-janitor-cli
                else pkgSet.bit-janitor;
              defaultText = lib.literalExpression ''
                bit-janitor.packages.''${pkgs.stdenv.hostPlatform.system}.bit-janitor
                # or .bit-janitor-cli when programs.bit-janitor.headless = true
              '';
              description = "The bit-janitor package to install.";
            };
          };

          config = lib.mkIf cfg.enable (
            { environment.systemPackages = [ cfg.package ]; }
            // lib.optionalAttrs enablePolkit {
              security.polkit.enable = lib.mkIf (!cfg.headless) (lib.mkDefault true);
            }
          );
        };
    in
    {
      packages = forAllSystems (system: mkPackages nixpkgs.legacyPackages.${system});

      apps = forAllSystems (system:
        let p = self.packages.${system}; in {
          default = mkApp p.default;
          bit-janitor = mkApp p.bit-janitor;
          cli = mkApp p.cli;
          bit-janitor-cli = mkApp p.bit-janitor-cli;
        });

      overlays = rec {
        bit-janitor = _final: prev:
          let p = mkPackages prev; in {
            inherit (p) bit-janitor bit-janitor-cli;
          };
        default = bit-janitor;
      };

      nixosModules = rec {
        bit-janitor = mkSystemModule {
          osLabel = "NixOS";
          enablePolkit = true;
        };
        default = bit-janitor;
      };

      darwinModules = rec {
        bit-janitor = mkSystemModule {
          osLabel = "macOS";
        };
        default = bit-janitor;
      };

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;
        in
        {
          default = pkgs.mkShell ({
            nativeBuildInputs = with pkgs; [
              rustc
              cargo
              rust-analyzer
              clippy
              rustfmt
              cargo-nextest
            ] ++ pkgs.lib.optionals isLinux [ pkg-config ];

            buildInputs = guiRuntimeLibs;

            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          } // pkgs.lib.optionalAttrs isLinux {
            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath guiRuntimeLibs;
          });
        });

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          cleanSrc = mkCleanSrc lib;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;
        in
        {
          default = self.packages.${system}.default;
          cli = self.packages.${system}.cli;

          fmt = pkgs.runCommand "bit-janitor-fmt"
            { nativeBuildInputs = [ pkgs.rustfmt ]; }
            ''
              set -euo pipefail
              cd ${cleanSrc}
              mapfile -d "" files < <(find src tests -name '*.rs' -print0)
              if [ "''${#files[@]}" -eq 0 ]; then
                echo "Error: no Rust source files found in src/ or tests/" >&2
                exit 1
              fi
              rustfmt --edition ${edition} --check "''${files[@]}"
              touch "$out"
            '';

          clippy = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor-clippy";
            inherit version;
            src = cleanSrc;
            cargoLock.lockFile = ./Cargo.lock;

            nativeBuildInputs =
              lib.optionals isLinux [ pkgs.pkg-config ]
              ++ [ pkgs.clippy ];

            buildInputs = guiRuntimeLibs;

            buildPhase = ''
              runHook preBuild
              cargo clippy --offline --all-targets --all-features -- -D warnings
              cargo clippy --offline --all-targets --no-default-features -- -D warnings
              runHook postBuild
            '';

            doCheck = false;

            installPhase = ''
              mkdir -p "$out"
            '';
          };

          flake-outputs = import ./nix/flake-outputs-check.nix {
            inherit self nixpkgs pkgs system;
          };
        });
    };
}
