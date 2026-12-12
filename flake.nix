{
  description = "BitJanitor — Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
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

      mkPackages = pkgs:
        let
          lib = pkgs.lib;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          cleanSrc = mkCleanSrc lib;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;

          desktopItem = pkgs.makeDesktopItem {
            name = "bit-janitor";
            desktopName = "BitJanitor";
            genericName = "System & Nix Disk Cleaner";
            comment = "Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";
            exec = "bit-janitor";
            icon = "bit-janitor";
            terminal = false;
            categories = [
              "System"
              "Utility"
            ];
            keywords = [
              "nix"
              "nixos"
              "linux"
              "macos"
              "cleaner"
              "garbage"
              "disk"
            ];
            startupWMClass = "bit-janitor";
          };

          bit-janitor = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor";
            version = "0.2.0"; # x-release-please-version
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs =
              lib.optionals isLinux (with pkgs; [
                pkg-config
                makeWrapper
                copyDesktopItems
              ])
              ++ lib.optionals isDarwin (with pkgs; [
                librsvg
                libicns
              ]);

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

            meta = with lib; {
              description = "Nix-first disk-cleaning and maintenance application for NixOS, Linux, and macOS";
              homepage = "https://github.com/jonatanlins/bit-janitor";
              license = licenses.mit;
              mainProgram = "bit-janitor";
              platforms = platforms.linux ++ platforms.darwin;
            };
          };

          bit-janitor-cli = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor-cli";
            version = "0.2.0"; # x-release-please-version
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            buildNoDefaultFeatures = true;

            meta = with lib; {
              description = "Headless CLI for BitJanitor";
              homepage = "https://github.com/jonatanlins/bit-janitor";
              license = licenses.mit;
              mainProgram = "bit-janitor";
              platforms = platforms.linux ++ platforms.darwin;
            };
          };
        in
        {
          inherit bit-janitor bit-janitor-cli;
          default = bit-janitor;
          cli = bit-janitor-cli;
        };
    in
    {
      packages = forAllSystems (system: mkPackages nixpkgs.legacyPackages.${system});

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/bit-janitor";
        };
        bit-janitor = {
          type = "app";
          program = "${self.packages.${system}.bit-janitor}/bin/bit-janitor";
        };
        cli = {
          type = "app";
          program = "${self.packages.${system}.cli}/bin/bit-janitor";
        };
        bit-janitor-cli = {
          type = "app";
          program = "${self.packages.${system}.bit-janitor-cli}/bin/bit-janitor";
        };
      });

      overlays = rec {
        bit-janitor = _final: prev:
          let
            p = mkPackages prev;
          in
          {
            inherit (p) bit-janitor bit-janitor-cli;
          };
        default = bit-janitor;
      };

      nixosModules = rec {
        bit-janitor = { config, lib, pkgs, ... }:
          let
            cfg = config.programs.bit-janitor;
            system = pkgs.stdenv.hostPlatform.system;
            pkgSet = self.packages.${system} or (mkPackages pkgs);
          in
          {
            options.programs.bit-janitor = {
              enable = lib.mkEnableOption "BitJanitor, a disk-cleaning and maintenance application for NixOS";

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

            config = lib.mkIf cfg.enable {
              environment.systemPackages = [ cfg.package ];
              security.polkit.enable = lib.mkIf (!cfg.headless) (lib.mkDefault true);
            };
          };
        default = bit-janitor;
      };

      darwinModules = rec {
        bit-janitor = { config, lib, pkgs, ... }:
          let
            cfg = config.programs.bit-janitor;
            system = pkgs.stdenv.hostPlatform.system;
            pkgSet = self.packages.${system} or (mkPackages pkgs);
          in
          {
            options.programs.bit-janitor = {
              enable = lib.mkEnableOption "BitJanitor, a disk-cleaning and maintenance application for macOS";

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

            config = lib.mkIf cfg.enable {
              environment.systemPackages = [ cfg.package ];
            };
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
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          cleanSrc = mkCleanSrc lib;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;
        in
        {
          default = self.packages.${system}.default;
          cli = self.packages.${system}.cli;

          fmt = pkgs.runCommand "bit-janitor-fmt"
            {
              nativeBuildInputs = [ pkgs.rustfmt ];
            }
            ''
              cd ${cleanSrc}
              files=$(find src tests -name '*.rs' 2>/dev/null || true)
              if [ -n "$files" ]; then
                rustfmt --edition 2024 --check $files
              fi
              touch "$out"
            '';

          clippy = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor-clippy";
            version = "0.2.0"; # x-release-please-version
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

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

          flake-outputs =
            let
              extendedPkgs = pkgs.extend self.overlays.default;
              hasPkg = cfg: pkg:
                lib.any (p: (p.drvPath or null) == pkg.drvPath) cfg.config.environment.systemPackages;

              linuxValid =
                if !isLinux then true
                else
                  let
                    evalNixos = extraModule:
                      nixpkgs.lib.nixosSystem {
                        modules = [
                          {
                            nixpkgs.pkgs = pkgs;
                            system.stateVersion = lib.trivial.release;
                          }
                          self.nixosModules.default
                          extraModule
                        ];
                      };
                    guiNixos = evalNixos {
                      programs.bit-janitor.enable = true;
                    };
                    cliNixos = evalNixos {
                      programs.bit-janitor = {
                        enable = true;
                        headless = true;
                      };
                    };
                    cliWithDePolkitNixos = evalNixos {
                      programs.bit-janitor = {
                        enable = true;
                        headless = true;
                      };
                      security.polkit.enable = lib.mkDefault true;
                    };
                    overridePolkitNixos = evalNixos {
                      programs.bit-janitor.enable = true;
                      security.polkit.enable = false;
                    };
                    disabledNixos = evalNixos {
                      programs.bit-janitor.enable = false;
                    };
                  in
                  assert hasPkg guiNixos self.packages.${system}.bit-janitor;
                  assert !(hasPkg guiNixos self.packages.${system}.bit-janitor-cli);
                  assert guiNixos.config.security.polkit.enable == true;
                  assert hasPkg cliNixos self.packages.${system}.bit-janitor-cli;
                  assert !(hasPkg cliNixos self.packages.${system}.bit-janitor);
                  assert cliNixos.config.security.polkit.enable == false;
                  assert cliWithDePolkitNixos.config.security.polkit.enable == true;
                  assert overridePolkitNixos.config.security.polkit.enable == false;
                  assert !(hasPkg disabledNixos self.packages.${system}.bit-janitor);
                  assert !(hasPkg disabledNixos self.packages.${system}.bit-janitor-cli);
                  assert disabledNixos.config.security.polkit.enable == false;
                  true;

              darwinValid =
                if !isDarwin then true
                else
                  let
                    darwinBaseStub = { lib, ... }: {
                      options.environment.systemPackages = lib.mkOption {
                        type = lib.types.listOf lib.types.package;
                        default = [ ];
                      };
                      config._module.args.pkgs = pkgs;
                    };
                    evalDarwin = extraModule:
                      lib.evalModules {
                        modules = [
                          darwinBaseStub
                          self.darwinModules.default
                          extraModule
                        ];
                      };
                    guiDarwin = evalDarwin {
                      programs.bit-janitor.enable = true;
                    };
                    cliDarwin = evalDarwin {
                      programs.bit-janitor = {
                        enable = true;
                        headless = true;
                      };
                    };
                    disabledDarwin = evalDarwin {
                      programs.bit-janitor.enable = false;
                    };
                  in
                  assert hasPkg guiDarwin self.packages.${system}.bit-janitor;
                  assert !(hasPkg guiDarwin self.packages.${system}.bit-janitor-cli);
                  assert hasPkg cliDarwin self.packages.${system}.bit-janitor-cli;
                  assert !(hasPkg cliDarwin self.packages.${system}.bit-janitor);
                  assert !(hasPkg disabledDarwin self.packages.${system}.bit-janitor);
                  assert !(hasPkg disabledDarwin self.packages.${system}.bit-janitor-cli);
                  true;
            in
            assert extendedPkgs.bit-janitor.drvPath == self.packages.${system}.bit-janitor.drvPath;
            assert extendedPkgs.bit-janitor-cli.drvPath == self.packages.${system}.bit-janitor-cli.drvPath;
            assert linuxValid;
            assert darwinValid;
            pkgs.runCommand "bit-janitor-flake-outputs" { } ''
              touch "$out"
            '';
        });
    };
}
