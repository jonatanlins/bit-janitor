{
  description = "Nix Cleaner — Nix-first disk-cleaning and maintenance application for NixOS and Linux";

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
            name = "nix-cleaner";
            desktopName = "Nix Cleaner";
            genericName = "Linux & Nix Disk Cleaner";
            comment = "Nix-first disk-cleaning and maintenance application for NixOS and Linux";
            exec = "nix-cleaner";
            icon = "nix-cleaner";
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
            startupWMClass = "nix-cleaner";
          };

          nix-cleaner = pkgs.rustPlatform.buildRustPackage {
            pname = "nix-cleaner";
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
              install -Dm644 ${./assets/nix-cleaner.svg} \
                "$out/share/icons/hicolor/scalable/apps/nix-cleaner.svg"
              wrapProgram "$out/bin/nix-cleaner" \
                --prefix LD_LIBRARY_PATH : "${lib.makeLibraryPath guiRuntimeLibs}"
            '';

            meta = with lib; {
              description = "Nix-first disk-cleaning and maintenance application for NixOS and Linux";
              homepage = "https://github.com/jonatanlins/nix-cleaner";
              license = licenses.mit;
              mainProgram = "nix-cleaner";
              platforms = platforms.linux;
            };
          };

          nix-cleaner-cli = pkgs.rustPlatform.buildRustPackage {
            pname = "nix-cleaner-cli";
            version = "0.1.0";
            src = cleanSrc;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            buildNoDefaultFeatures = true;

            meta = with lib; {
              description = "Headless CLI for Nix Cleaner";
              homepage = "https://github.com/jonatanlins/nix-cleaner";
              license = licenses.mit;
              mainProgram = "nix-cleaner";
              platforms = platforms.linux;
            };
          };
        in
        {
          inherit nix-cleaner nix-cleaner-cli;
          default = nix-cleaner;
          cli = nix-cleaner-cli;
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/nix-cleaner";
        };
        nix-cleaner = {
          type = "app";
          program = "${self.packages.${system}.nix-cleaner}/bin/nix-cleaner";
        };
        cli = {
          type = "app";
          program = "${self.packages.${system}.cli}/bin/nix-cleaner";
        };
        nix-cleaner-cli = {
          type = "app";
          program = "${self.packages.${system}.nix-cleaner-cli}/bin/nix-cleaner";
        };
      });

      overlays = rec {
        nix-cleaner = _final: prev: {
          nix-cleaner = self.packages.${prev.stdenv.hostPlatform.system}.nix-cleaner;
          nix-cleaner-cli = self.packages.${prev.stdenv.hostPlatform.system}.nix-cleaner-cli;
        };
        default = nix-cleaner;
      };

      nixosModules = rec {
        nix-cleaner = { config, lib, pkgs, ... }:
          let
            cfg = config.programs.nix-cleaner;
            system = pkgs.stdenv.hostPlatform.system;
          in
          {
            options.programs.nix-cleaner = {
              enable = lib.mkEnableOption "Nix Cleaner, a disk-cleaning and maintenance application for NixOS";

              headless = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = "Install the headless CLI-only build without GUI dependencies.";
              };

              package = lib.mkOption {
                type = lib.types.package;
                default =
                  if cfg.headless
                  then self.packages.${system}.nix-cleaner-cli
                  else self.packages.${system}.nix-cleaner;
                defaultText = lib.literalExpression ''
                  nix-cleaner.packages.''${pkgs.stdenv.hostPlatform.system}.nix-cleaner
                  # or .nix-cleaner-cli when programs.nix-cleaner.headless = true
                '';
                description = "The nix-cleaner package to install.";
              };
            };

            config = lib.mkIf cfg.enable {
              environment.systemPackages = [ cfg.package ];
              security.polkit.enable = lib.mkIf (!cfg.headless) (lib.mkDefault true);
            };
          };
        default = nix-cleaner;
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

          fmt = pkgs.runCommand "nix-cleaner-fmt"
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
            pname = "nix-cleaner-clippy";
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
                programs.nix-cleaner.enable = true;
              };
              cliNixos = evalNixos {
                programs.nix-cleaner = {
                  enable = true;
                  headless = true;
                };
              };
              cliWithDePolkitNixos = evalNixos {
                programs.nix-cleaner = {
                  enable = true;
                  headless = true;
                };
                security.polkit.enable = lib.mkDefault true;
              };
              overridePolkitNixos = evalNixos {
                programs.nix-cleaner.enable = true;
                security.polkit.enable = false;
              };
              disabledNixos = evalNixos {
                programs.nix-cleaner.enable = false;
              };
            in
            assert extendedPkgs.nix-cleaner.drvPath == self.packages.${system}.nix-cleaner.drvPath;
            assert extendedPkgs.nix-cleaner-cli.drvPath == self.packages.${system}.nix-cleaner-cli.drvPath;
            assert hasPkg guiNixos self.packages.${system}.nix-cleaner;
            assert !(hasPkg guiNixos self.packages.${system}.nix-cleaner-cli);
            assert guiNixos.config.security.polkit.enable == true;
            assert hasPkg cliNixos self.packages.${system}.nix-cleaner-cli;
            assert !(hasPkg cliNixos self.packages.${system}.nix-cleaner);
            assert cliNixos.config.security.polkit.enable == false;
            assert cliWithDePolkitNixos.config.security.polkit.enable == true;
            assert overridePolkitNixos.config.security.polkit.enable == false;
            assert !(hasPkg disabledNixos self.packages.${system}.nix-cleaner);
            assert !(hasPkg disabledNixos self.packages.${system}.nix-cleaner-cli);
            assert disabledNixos.config.security.polkit.enable == false;
            pkgs.runCommand "nix-cleaner-flake-outputs" { } ''
              touch "$out"
            '';
        });
    };
}
