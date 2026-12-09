{
  description = "Nix Cleaner — disk-cleaning and maintenance application specialized for NixOS";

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
    in
    {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          lib = pkgs.lib;

          cleanSrc = lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let
                baseName = baseNameOf (toString path);
              in
              !(baseName == "target"
                || baseName == ".git"
                || baseName == ".direnv"
                || baseName == "result"
                || lib.hasPrefix "result-" baseName);
          };

          guiRuntimeLibs = with pkgs; [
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

          desktopItem = pkgs.makeDesktopItem {
            name = "nix-cleaner";
            desktopName = "Nix Cleaner";
            genericName = "NixOS Disk Cleaner";
            comment = "Disk-cleaning and maintenance application specialized for NixOS";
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
              "cleaner"
              "garbage"
              "disk"
            ];
          };
        in
        {
          default = pkgs.rustPlatform.buildRustPackage {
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
              description = "Disk-cleaning and maintenance application specialized for NixOS";
              homepage = "https://github.com/jonatanlins/nix-cleaner";
              license = licenses.mit;
              mainProgram = "nix-cleaner";
              platforms = platforms.linux;
            };
          };

          cli = pkgs.rustPlatform.buildRustPackage {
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
        });

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/nix-cleaner";
        };
        cli = {
          type = "app";
          program = "${self.packages.${system}.cli}/bin/nix-cleaner";
        };
      });

      devShells = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          guiRuntimeLibs = with pkgs; [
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
          cleanSrc = lib.cleanSourceWith {
            src = ./.;
            filter = path: type:
              let
                baseName = baseNameOf (toString path);
              in
              !(baseName == "target"
                || baseName == ".git"
                || baseName == ".direnv"
                || baseName == "result"
                || lib.hasPrefix "result-" baseName);
          };
          guiRuntimeLibs = with pkgs; [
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
        });
    };
}
