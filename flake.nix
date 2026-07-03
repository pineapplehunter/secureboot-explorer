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
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      perSystem =
        {
          pkgs,
          lib,
          system,
          ...
        }:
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
              (rust-bin.stable.latest.default.override {
                extensions = [
                  "rust-src"
                  "rust-analyzer"
                ];
                targets = [ ];
              })
            ];
          };

          # Use nixfmt for all nix files
          formatter = pkgs.nixfmt-tree;

          # NixOS tests run in a VM with swtpm
          checks = {
            nixos-test = import ./tests/nixos-test.nix {
              inherit pkgs lib system;
            };
          };
        };
    };
}
