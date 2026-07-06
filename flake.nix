{
  description = "A basic shell";

  inputs.nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";
  inputs.flake-parts.url = "github:hercules-ci/flake-parts";
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay?ref=stable";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { flake-parts, ... }@inputs:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "aarch64-linux"
        "x86_64-linux"
      ];

      perSystem =
        { pkgs, system, ... }:
        let
          workspacePackages = pkgs.callPackage ./nix/packages.nix { };
        in
        {
          _module.args.pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [
              inputs.rust-overlay.overlays.default
              # Add overlays as needed
            ];
          };

          devShells.default = pkgs.mkShell {
            packages = with pkgs; [
              pkg-config
              rustPlatform.bindgenHook
              gtk4
              libadwaita
              tpm2-tss
              webkitgtk_4_1
              nodejs
              cargo-tauri
              sqlx-cli
              (rust-bin.stable.latest.default.override {
                extensions = [
                  "rust-src"
                  "rust-analyzer"
                ];
                targets = [ ];
              })
            ];
            env.DATABASE_URL = "sqlite::memory:";
          };

          # Use nixfmt for all nix files
          formatter = pkgs.nixfmt-tree;

          packages = {
            bios-parser = workspacePackages.biosParser;
            ima-parser = workspacePackages.imaParser;
            explorer-tauri = workspacePackages.explorerTauri;
            secureboot-toolbox = workspacePackages.securebootToolbox;
          };

          # NixOS tests run in a VM with swtpm
          checks = {
            nixos-test = pkgs.callPackage ./tests/nixos-test.nix {
              inherit (workspacePackages)
                biosParser
                imaParser
                explorerTauri
                securebootToolbox
                ;
            };
          };
        };
    };
}
