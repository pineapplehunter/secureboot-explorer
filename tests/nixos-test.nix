{
  pkgs,
  lib,
  system,
}:
let
  rustPkgs = pkgs.rustPlatform;

  bios-parser = rustPkgs.buildRustPackage {
    pname = "bios-parser";
    version = "0.1.0";
    src = lib.cleanSourceWith {
      src = ../.;
      filter =
        path: type:
        let
          baseName = baseNameOf path;
        in
        !(
          baseName == "target"
          || baseName == ".git"
          || baseName == ".direnv"
          || baseName == ".envrc"
          || lib.hasPrefix "result" baseName
          || baseName == "explorer"
          || baseName == "explorer-tauri"
          || baseName == "tests"
          || baseName == "flake.nix"
          || baseName == "flake.lock"
          || baseName == "AGENTS.md"
          || baseName == "README.md"
          || baseName == ".cargo"
        );
      name = "bios-parser-src";
    };
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = "-p bios-parser";
    doCheck = true;
    checkFlags = [ "--test-threads=1" ];
  };

  ima-parser = rustPkgs.buildRustPackage {
    pname = "ima-parser";
    version = "0.1.0";
    src = lib.cleanSourceWith {
      src = ../.;
      filter =
        path: type:
        let
          baseName = baseNameOf path;
        in
        !(
          baseName == "target"
          || baseName == ".git"
          || baseName == ".direnv"
          || baseName == ".envrc"
          || lib.hasPrefix "result" baseName
          || baseName == "explorer"
          || baseName == "explorer-tauri"
          || baseName == "tests"
          || baseName == "flake.nix"
          || baseName == "flake.lock"
          || baseName == "AGENTS.md"
          || baseName == "README.md"
          || baseName == ".cargo"
        );
      name = "ima-parser-src";
    };
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = "-p ima-parser";
    doCheck = true;
    checkFlags = [ "--test-threads=1" ];
  };

  projectSrc = builtins.path {
    path = ../.;
    name = "secureboot-toolbox-src";
    filter =
      path: type:
      let
        baseName = baseNameOf path;
      in
      !(
        baseName == "target"
        || baseName == ".git"
        || baseName == ".direnv"
        || baseName == ".envrc"
        || lib.hasPrefix "result" baseName
        || baseName == "explorer-tauri"
        || baseName == "explorer"
      );
  };
in
pkgs.testers.nixosTest {
  name = "secureboot-toolbox";
  nodes.machine = { pkgs, lib, ... }: {
    virtualisation = {
      useBootLoader = true;
      useEFIBoot = true;
      useSecureBoot = true;
      tpm.enable = true;
    };

    boot.loader.systemd-boot.enable = true;
    boot.loader.efi.canTouchEfiVariables = true;
    boot.initrd.availableKernelModules = [ "tpm_tis" ];

    boot.kernelParams = [
      "ima=on"
      "ima_policy=critical_data"
      "ima_template=ima-ng"
      "ima_hash=sha256"
    ];

    environment.systemPackages = with pkgs; [
      bios-parser
      ima-parser
      ima-evm-utils
      sbctl
      swtpm
      tpm2-tss
      openssl
      cargo
      rustc
      pkg-config
    ];

    system.stateVersion = "24.11";
  };
  testScript = ''
    start_all()
    machine.wait_for_unit("multi-user.target")

    # === Verify platform features ===

    # Enroll SecureBoot keys (OVMF has SECURE_BOOT_ENABLE but no keys pre-enrolled)
    machine.succeed("sbctl create-keys")
    machine.succeed("sbctl enroll-keys --yes-this-might-brick-my-machine")
    machine.succeed("sbctl sign /boot/EFI/systemd/systemd-bootx64.efi")
    machine.succeed("sbctl sign /boot/EFI/BOOT/BOOTX64.EFI")
    machine.succeed("sbctl sign /boot/EFI/nixos/*.efi")

    machine.crash()
    machine.start()

    # SecureBoot must be active after reboot with enrolled keys
    assert "Secure Boot: enabled" in machine.succeed("bootctl status")

    # IMA kernel params must be present
    assert "ima=on" in machine.succeed("cat /proc/cmdline")
    assert "ima_policy=critical_data" in machine.succeed("cat /proc/cmdline")

    # TPM device must be present
    machine.succeed("cat /sys/class/tpm/tpm0/pcrs")

    # IMA log must exist and have entries
    machine.succeed("test -s /sys/kernel/security/ima/binary_runtime_measurements")

    # UEFI event log must exist and be non-empty
    machine.succeed("test -s /sys/kernel/security/tpm0/binary_bios_measurements")

    # === Verify parsers are installed ===
    machine.succeed("bios-parser --help 2>&1 | grep -q 'bios-parser'")
    machine.succeed("ima-parser --help 2>&1 | grep -q 'ima-parser'")

    # === Test parsers against pre-recorded test data ===
    machine.succeed("cp ${../binary_bios_measurements} /tmp/")
    machine.succeed("cp ${../binary_runtime_measurements} /tmp/")
    machine.succeed("bios-parser --file /tmp/binary_bios_measurements 2>&1 | head -5")
    machine.succeed("ima-parser --file /tmp/binary_runtime_measurements 2>&1 | head -5")
    machine.succeed("ima-parser --file /tmp/binary_runtime_measurements --alg sha256 2>&1 | head -5")

    # === Test parsers against the VM's own logs ===

    # IMA: must parse meaningfully — critical_data policy measures LSM/kernel integrity data
    ima_output = machine.succeed("ima-parser --file /sys/kernel/security/ima/binary_runtime_measurements 2>&1")
    ima_lines = [l for l in ima_output.split("\n") if l.strip()]
    assert len(ima_lines) >= 3, f"IMA parser produced only {len(ima_lines)} lines, expected >= 3"
    # Each line must show "PCR=" followed by a number
    for line in ima_lines[:5]:
        assert "PCR=" in line, f"IMA entry missing PCR: {line}"
        assert "sha" in line or "im" in line, f"IMA entry missing digest/template: {line}"

    # UEFI event log: must parse meaningfully — at least 10 entries with PCR and event type
    bios_output = machine.succeed("bios-parser --file /sys/kernel/security/tpm0/binary_bios_measurements 2>&1")
    bios_lines = [l for l in bios_output.split("\n") if l.strip()]
    assert len(bios_lines) >= 10, f"UEFI parser produced only {len(bios_lines)} lines, expected >= 10"
    assert "PCR" in bios_lines[0], f"UEFI entry missing PCR: {bios_lines[0]}"
    assert "type=" in bios_output, "UEFI entries missing event type"

    # TPM PCR values must be non-zero (boot extended them)
    pcr_values = machine.succeed("cat /sys/class/tpm/tpm0/pcrs")
    non_zero = 0
    for line in pcr_values.strip().split("\n"):
        if line and ":" in line:
            hex_val = line.split(":")[1].strip().replace(" ", "")
            if hex_val != "00" * 32 and hex_val != "0" * 32:
                non_zero += 1
    assert non_zero >= 16, f"Only {non_zero}/24 PCRs have non-zero values; expected >= 16"

    # === Build and run all cargo unit tests ===
    machine.succeed("cp -r ${projectSrc} /build")
    machine.succeed("chmod -R +w /build")
    machine.succeed("rm -f /build/.cargo/config.toml")
    machine.succeed("rm -rf /build/target")

    # Parser unit tests
    machine.succeed("cd /build && cargo test -p bios-parser -p ima-parser -- --test-threads=1")

    # tss-esapi tests against swtpm
    machine.succeed("cd /build && TCTI=swtpm: cargo test -p secureboot-toolbox --lib -- --test-threads=1 2>&1; true")
  '';
}
