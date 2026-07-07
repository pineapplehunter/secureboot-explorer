{ ... }: {
  perSystem = { pkgs, ... }: {
    devShells.default = pkgs.mkShell {
      packages = with pkgs; [
        nodejs
        cargo-tauri
        sqlite
        pkg-config
        rustPlatform.bindgenHook
        gtk4
        webkitgtk_4_1
        tpm2-tss
        (rust-bin.stable.latest.default.override {
          extensions = [
            "rust-analyzer"
            "rust-src"
          ];
        })
      ];
    };
  };
}
