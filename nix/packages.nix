{
  lib,
  buildNpmPackage,
  nodejs,
  rustPlatform,
  runCommand,
  pkg-config,
  dbus,
  tpm2-tss,
  webkitgtk_4_1,
  openssl,
}:
let
  workspaceRoot = ../.;

  frontend = buildNpmPackage {
    pname = "secureboot-toolbox-frontend";
    version = "0.1.0";
    src = ../explorer-tauri/frontend;
    npmDepsHash = "sha256-QTcpIXj/zNZmCtYqd5IkiNCGkocZDsWOwqnXp2WJ1zQ=";

    installPhase = ''
      runHook preInstall

      mkdir -p "$out"
      cp -r dist "$out"

      runHook postInstall
    '';
  };

  src = lib.fileset.toSource {
    root = workspaceRoot;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../bios-parser
      ../ima-parser
      ../explorer-tauri
      ../explorer-tauri/src/bin
      ../binary_bios_measurements
      ../binary_runtime_measurements
      ../binary_runtime_measurements_sha1
      ../binary_runtime_measurements_sha256
    ];
  };

  securebootToolbox = rustPlatform.buildRustPackage {
    pname = "secureboot-toolbox";
    version = "0.1.0";
    inherit src;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = [
      "--workspace"
      "--bins"
      "--bin"
      "cross-reference-modules"
      "--features=tauri/custom-protocol"
    ];
    preBuild = ''
      ln -sfn ${frontend}/dist explorer-tauri/frontend/dist
    '';
    doCheck = true;
    checkFlags = [ "--test-threads=1" ];
    nativeBuildInputs = [
      nodejs
      pkg-config
    ];
    buildInputs = [
      dbus
      dbus.dev
      tpm2-tss
      webkitgtk_4_1
      openssl
    ];
  };
in
{
  inherit securebootToolbox;

  explorerTauri = securebootToolbox;

  biosParser = runCommand "bios-parser-0.1.0" { } ''
    mkdir -p $out/bin
    ln -s ${securebootToolbox}/bin/bios-parser $out/bin/bios-parser
  '';

  imaParser = runCommand "ima-parser-0.1.0" { } ''
    mkdir -p $out/bin
    ln -s ${securebootToolbox}/bin/ima-parser $out/bin/ima-parser
  '';
}
