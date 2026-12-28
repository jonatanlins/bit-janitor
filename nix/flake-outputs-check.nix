{
  self,
  nixpkgs,
  pkgs,
  system,
}:
let
  lib = pkgs.lib;
  isLinux = pkgs.stdenv.hostPlatform.isLinux;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;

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
''
