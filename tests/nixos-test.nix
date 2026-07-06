{
  lib,
  testers,
  biosParser,
  imaParser,
  explorerTauri,
  securebootToolbox,
  ...
}:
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

              CRYPTO_AEAD = yes;
              CRYPTO_AES_NI_INTEL = yes;
              CRYPTO_LIB_GF128MUL = yes;
            };
          }
        ];
        kernelParams = [
          "ima=on"
          "ima_policy=critical_data"
          "ima_policy=tcb"
          "ima_hash=sha256"
        ];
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
        biosParser
        imaParser
        explorerTauri
        securebootToolbox
        ima-evm-utils
        sbctl
        swtpm
        tpm2-tools
        tpm2-tss
        openssl
        pkg-config
        file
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
    machine.succeed("for f in /boot/EFI/nixos/*bzImage*.efi; do [ -e \"$f\" ] && sbctl sign \"$f\"; done")
    machine.succeed("for f in /boot/EFI/nixos/*.efi; do file -b \"$f\" | grep -q 'PE32.*x86-64' && sbctl sign \"$f\" || echo \"skipping non-x86_64 PE EFI: $f\"; done")

    machine.shutdown()
    machine.start()

    # SecureBoot must be active after reboot with enrolled keys
    assert "Secure Boot: enabled" in machine.succeed("bootctl status")

    # TPM device must be present
    machine.succeed("test -e /dev/tpmrm0 -o -e /dev/tpm0")

    # These crypto primitives are needed early in boot on encrypted systems.
    # Build them in so they cannot appear as unmeasured loadable modules.
    machine.fail("grep -E '^(aead|aesni_intel|gf128mul) ' /proc/modules")

    # securityfs is where the kernel exposes the IMA measurement log.
    machine.succeed("mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security")

    # IMA log must exist and have entries
    machine.succeed("test -f /sys/kernel/security/integrity/ima/binary_runtime_measurements")

    # === Verify parsers are installed ===
    machine.succeed("bios-parser --help 2>&1 | grep -q 'bios-parser'")
    machine.succeed("ima-parser --help 2>&1 | grep -q 'ima-parser'")

    # === Test parsers against the VM's own logs ===
    ima_output = machine.succeed("ima-parser /sys/kernel/security/integrity/ima/binary_runtime_measurements 2>&1 | tee /tmp/secureboot-toolbox-ima-parser.txt")
    machine.copy_from_machine("/tmp/secureboot-toolbox-ima-parser.txt")
    ima_lines = [l for l in ima_output.split("\n") if l.strip()]
    assert len(ima_lines) >= 3, f"IMA parser produced only {len(ima_lines)} lines, expected >= 3"
    for line in ima_lines[:5]:
        assert "PCR=" in line, f"IMA entry missing PCR: {line}"
        assert "sha" in line or "im" in line, f"IMA entry missing digest/template: {line}"

    # === Exercise the real module cross-reference path ===
    xref_output = machine.succeed("cross-reference-modules 2>&1 | tee /tmp/secureboot-toolbox-xref.json")
    machine.copy_from_machine("/tmp/secureboot-toolbox-xref.json")
    assert '"measured_and_loaded":["' in xref_output, f"expected at least one measured and loaded module, got: {xref_output}"
    assert '"hash_verified":[{' in xref_output, f"expected at least one verified module hash, got: {xref_output}"

    if machine.succeed("test -e /sys/kernel/security/tpm0/binary_bios_measurements && echo yes || echo no").strip() == "yes":
        bios_output = machine.succeed("bios-parser /sys/kernel/security/tpm0/binary_bios_measurements 2>&1")
        bios_lines = [l for l in bios_output.split("\n") if l.strip()]
        assert len(bios_lines) >= 10, f"UEFI parser produced only {len(bios_lines)} lines, expected >= 10"
        assert "PCR" in bios_lines[0], f"UEFI entry missing PCR: {bios_lines[0]}"
        assert "type=" in bios_output, "UEFI entries missing event type"

    machine.succeed("tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23")

  '';
}
