{
  description = "BitJanitor — Nix-first disk-cleaning and maintenance application for NixOS and Linux";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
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

      mkGuiRuntimeLibs = pkgs: with pkgs; [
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
      ];
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;
          cleanSrc = mkCleanSrc lib;
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;

          desktopItem = pkgs.makeDesktopItem {
            name = "bit-janitor";
            desktopName = "BitJanitor";
            genericName = "Linux & Nix Disk Cleaner";
            comment = "Nix-first disk-cleaning and maintenance application for NixOS and Linux";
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
              "cleaner"
              "garbage"
              "disk"
            ];
            startupWMClass = "bit-janitor";
          };

          bit-janitor = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor";
            version = "0.1.0";
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = with pkgs; [
              pkg-config
              makeWrapper
              copyDesktopItems
            ];

            buildInputs = guiRuntimeLibs;
            desktopItems = [ desktopItem ];

            postInstall = ''
              install -Dm644 ${./assets/bit-janitor.svg} \
                "$out/share/icons/hicolor/scalable/apps/bit-janitor.svg"
              wrapProgram "$out/bin/bit-janitor" \
                --prefix LD_LIBRARY_PATH : "${lib.makeLibraryPath guiRuntimeLibs}"
            '';

            meta = with lib; {
              description = "Nix-first disk-cleaning and maintenance application for NixOS and Linux";
              homepage = "https://github.com/jonatanlins/bit-janitor";
              license = licenses.mit;
              mainProgram = "bit-janitor";
              platforms = platforms.linux;
            };
          };

          bit-janitor-cli = pkgs.rustPlatform.buildRustPackage {
            pname = "bit-janitor-cli";
            version = "0.1.0";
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
              platforms = platforms.linux;
            };
          };
        in
        {
          inherit bit-janitor bit-janitor-cli;
          default = bit-janitor;
          cli = bit-janitor-cli;
        });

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
        bit-janitor = _final: prev: {
          bit-janitor = self.packages.${prev.stdenv.hostPlatform.system}.bit-janitor;
          bit-janitor-cli = self.packages.${prev.stdenv.hostPlatform.system}.bit-janitor-cli;
        };
        default = bit-janitor;
      };

      nixosModules = rec {
        bit-janitor = { config, lib, pkgs, ... }:
          let
            cfg = config.programs.bit-janitor;
            system = pkgs.stdenv.hostPlatform.system;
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
                  then self.packages.${system}.bit-janitor-cli
                  else self.packages.${system}.bit-janitor;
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

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          guiRuntimeLibs = mkGuiRuntimeLibs pkgs;
        in
        {
          default = pkgs.mkShell {
            nativeBuildInputs = with pkgs; [
              rustc
              cargo
              rust-analyzer
              clippy
              rustfmt
              cargo-nextest
              pkg-config
            ];

            buildInputs = guiRuntimeLibs;

            LD_LIBRARY_PATH = pkgs.lib.makeLibraryPath guiRuntimeLibs;
            RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
          };
        });

      checks = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;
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
            version = "0.1.0";
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            nativeBuildInputs = with pkgs; [
              pkg-config
              clippy
            ];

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
              hasPkg = cfg: pkg:
                lib.any (p: (p.drvPath or null) == pkg.drvPath) cfg.config.environment.systemPackages;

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
            assert extendedPkgs.bit-janitor.drvPath == self.packages.${system}.bit-janitor.drvPath;
            assert extendedPkgs.bit-janitor-cli.drvPath == self.packages.${system}.bit-janitor-cli.drvPath;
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
            pkgs.runCommand "bit-janitor-flake-outputs" { } ''
              touch "$out"
            '';
        });
    };
}
