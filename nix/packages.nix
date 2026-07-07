{
  perSystem =
    { config, pkgs, ... }:
    let
      frontend = pkgs.buildNpmPackage {
        pname =
          (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer/Cargo.toml)).package.name
          + "-frontend";
        version = (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer/Cargo.toml)).package.version;
        src = ../secureboot-explorer/frontend;
        npmDepsHash = "sha256-m28XxuhIPAAiCAgrQenWv50ezraNpCmvTcURCn0Gc1E=";

        installPhase = ''
          runHook preInstall

          mkdir -p "$out"
          cp -r dist "$out"

          runHook postInstall
        '';
      };

      src = pkgs.lib.fileset.toSource {
        root = ../.;
        fileset = pkgs.lib.fileset.unions [
          ../Cargo.toml
          ../Cargo.lock
          ../bios-parser
          ../ima-parser
          ../secureboot-explorer
          ../secureboot-explorer-daemon
          ../binary_bios_measurements
          ../binary_runtime_measurements
          ../binary_runtime_measurements_sha1
          ../binary_runtime_measurements_sha256
        ];
      };
    in
    {
      packages = {
        bios-parser = pkgs.rustPlatform.buildRustPackage {
          pname = (pkgs.lib.fromTOML (pkgs.lib.readFile ../bios-parser/Cargo.toml)).package.name;
          version = (pkgs.lib.fromTOML (pkgs.lib.readFile ../bios-parser/Cargo.toml)).package.version;
          inherit src;
          cargoLock.lockFile = ../Cargo.lock;
          buildAndTestSubdir = "bios-parser";
          doCheck = true;
        };

        ima-parser = pkgs.rustPlatform.buildRustPackage {
          pname = (pkgs.lib.fromTOML (pkgs.lib.readFile ../ima-parser/Cargo.toml)).package.name;
          version = (pkgs.lib.fromTOML (pkgs.lib.readFile ../ima-parser/Cargo.toml)).package.version;
          inherit src;
          cargoLock.lockFile = ../Cargo.lock;
          buildAndTestSubdir = "ima-parser";
          doCheck = true;
        };

        secureboot-explorer-daemon = pkgs.rustPlatform.buildRustPackage {
          pname =
            (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer-daemon/Cargo.toml)).package.name;
          version =
            (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer-daemon/Cargo.toml)).package.version;
          inherit src;
          cargoLock.lockFile = ../Cargo.lock;
          postInstall = ''
            mkdir -p "$out/share/dbus-1/system-services"
            cat > "$out/share/dbus-1/system-services/io.github.pineapplehunter.SecurebootExplorer.service" << EOF
            [D-BUS Service]
            Name=io.github.pineapplehunter.SecurebootExplorer
            Exec=$out/bin/secureboot-explorer-daemon
            User=root
            EOF

            mkdir -p "$out/share/dbus-1/system.d"
            cat > "$out/share/dbus-1/system.d/io.github.pineapplehunter.SecurebootExplorer.conf" << EOF
            <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
            "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
            <busconfig>
              <policy user="root">
                <allow own="io.github.pineapplehunter.SecurebootExplorer"/>
                <allow send_destination="io.github.pineapplehunter.SecurebootExplorer"/>
              </policy>
            </busconfig>
            EOF
          '';
          nativeBuildInputs = [
            pkgs.pkg-config
            pkgs.rustPlatform.bindgenHook
          ];
          buildInputs = [
            pkgs.dbus
            pkgs.tpm2-tss
            pkgs.openssl
          ];
          buildAndTestSubdir = "secureboot-explorer-daemon";
          doCheck = true;
        };

        secureboot-explorer = pkgs.rustPlatform.buildRustPackage {
          pname = (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer/Cargo.toml)).package.name;
          version = (pkgs.lib.fromTOML (pkgs.lib.readFile ../secureboot-explorer/Cargo.toml)).package.version;
          inherit src;
          cargoLock.lockFile = ../Cargo.lock;
          preBuild = ''
            ln -sfn ${frontend}/dist secureboot-explorer/frontend/dist
          '';
          doCheck = true;
          nativeBuildInputs = [
            pkgs.pkg-config
            pkgs.rustPlatform.bindgenHook
          ];
          buildInputs = [
            pkgs.dbus
            pkgs.tpm2-tss
            pkgs.webkitgtk_4_1
            pkgs.openssl
            pkgs.sqlite
          ];
          buildAndTestSubdir = "secureboot-explorer";
        };

        default = pkgs.symlinkJoin {
          name = "secureboot-toolbox";
          paths = [ config.packages.secureboot-explorer ];
          nativeBuildInputs = [ pkgs.makeWrapper ];

          postBuild = ''
            wrapProgram "$out/bin/secureboot-explorer" \
              --prefix PATH : ${
                pkgs.lib.makeBinPath [
                  pkgs.dbus
                  config.packages.secureboot-explorer-daemon
                ]
              }
          '';

          meta.mainProgram = "secureboot-explorer";
        };
      };
    };
}
