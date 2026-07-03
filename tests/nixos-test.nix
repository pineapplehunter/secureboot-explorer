{
  lib,
  rustPlatform,
  pkg-config,
  dbus,
  tpm2-tss,
  webkitgtk_4_1,
  openssl,
  testers,
}:
let
  workspaceRoot = ../.;

  # All workspace members + test data files.
  src = lib.fileset.toSource {
    root = workspaceRoot;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../bios-parser
      ../ima-parser
      ../explorer-tauri
      ../binary_bios_measurements
      ../binary_runtime_measurements
      ../binary_runtime_measurements_sha1
      ../binary_runtime_measurements_sha256
    ];
  };

  secureboot-toolbox = rustPlatform.buildRustPackage {
    pname = "secureboot-toolbox";
    version = "0.1.0";
    inherit src;
    cargoLock.lockFile = ../Cargo.lock;
    cargoBuildFlags = "--workspace";
    doCheck = true;
    checkFlags = [ "--test-threads=1" ];
    nativeBuildInputs = [ pkg-config ];
    buildInputs = [
      dbus
      dbus.dev
      tpm2-tss
      webkitgtk_4_1
      openssl
    ];
    installPhase = "true";
    postCheck = ''
      mkdir -p $out/libexec
      for f in target/release/deps/secureboot_toolbox_lib-*; do
        if [ -x "$f" ]; then
          cp "$f" "$out/libexec/secureboot-toolbox-test-runner"
          break
        fi
      done
    '';
  };
in
testers.nixosTest {
  name = "secureboot-toolbox";
  nodes.machine =
    {
      pkgs,
      config,
      lib,
      ...
    }:
    {
      virtualisation = {
        useBootLoader = true;
        useEFIBoot = true;
        useSecureBoot = true;
        tpm.enable = true;
      };

      boot = {
        loader.systemd-boot.enable = true;
        loader.efi.canTouchEfiVariables = true;
        initrd.availableKernelModules = [ "tpm_tis" ];
        initrd.systemd.enable = true;
        initrd.systemd.tpm2.enable = true;
        kernelPatches = [
          {
            name = "ima";
            patch = null;
            structuredExtraConfig = with lib.kernel; {
              IMA = yes;
              IMA_APPRAISE = yes;
              IMA_APPRAISE_BOOTPARAM = yes;
              IMA_DEFAULT_HASH_SHA256 = yes;
              IMA_KEXEC = yes;
              IMA_LSM_RULES = yes;
              IMA_MEASURE_ASYMMETRIC_KEYS = yes;
              IMA_NG_TEMPLATE = yes;
              IMA_QUEUE_EARLY_BOOT_KEYS = yes;
              IMA_READ_POLICY = yes;
              IMA_WRITE_POLICY = yes;
            };
          }
        ];
        kernelParams = [ "ima_policy=critical_data" ];
      };

      security = {
        tpm2.enable = true;
        lsm = [ "ima" ];
      };

      systemd.additionalUpstreamSystemUnits = lib.optionals config.systemd.tpm2.enable [
        "systemd-pcrfs-root.service"
        "systemd-pcrfs@.service"
        "systemd-pcrmachine.service"
        "systemd-pcrphase-initrd.service"
        "systemd-pcrphase-sysinit.service"
        "systemd-pcrphase.service"
      ];

      environment.systemPackages = with pkgs; [
        secureboot-toolbox
        ima-evm-utils
        sbctl
        swtpm
        tpm2-tools
        tpm2-tss
        openssl
        pkg-config
        xz
        zstd
        gzip
      ];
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

    machine.shutdown()
    machine.start()

    # SecureBoot must be active after reboot with enrolled keys
    assert "Secure Boot: enabled" in machine.succeed("bootctl status")

    # IMA kernel params must be present
    assert "ima=on" in machine.succeed("cat /proc/cmdline")
    assert "ima_policy=critical_data" in machine.succeed("cat /proc/cmdline")

    # TPM device must be present
    machine.succeed("test -e /dev/tpmrm0 -o -e /dev/tpm0")

    # securityfs is where the kernel exposes the IMA measurement log.
    machine.succeed("mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security")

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
    pcr_values = machine.succeed("tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23")
    non_zero = 0
    for line in pcr_values.strip().split("\n"):
        value = line.strip()
        if value.startswith("0x"):
            hex_val = value[2:].strip().lower()
            if hex_val != "00" * 32 and hex_val != "0" * 64:
                non_zero += 1
    assert non_zero >= 16, f"Only {non_zero}/24 PCRs have non-zero values; expected >= 16"

    # === Run toolbox tests that need real files ===
    # The test runner is compiled during the Nix build (with conditions skipping
    # when /proc/modules and IMA log are absent) and installed at
    # $out/libexec/secureboot-toolbox-test-runner.
    machine.succeed("${secureboot-toolbox}/libexec/secureboot-toolbox-test-runner test_cross_reference_modules_real --test-threads=1")
    machine.succeed("${secureboot-toolbox}/libexec/secureboot-toolbox-test-runner test_hash_verification_real --test-threads=1")
  '';
}
