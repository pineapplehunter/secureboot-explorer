{ config, ... }:
let
  flake-config = config;
in
{
  perSystem = { pkgs, config, ... }: {
    checks.nixos-test =
      pkgs.callPackage
        (
          {
            testers,
            pkgs,
            ima-parser,
            bios-parser,
            secureboot-toolbox,
            ...
          }:
          let
            diskImagePath = "/tmp/secureboot-toolbox-machine.qcow2";
            runtimeDiskImageBuilder = pkgs.writeShellScript "build-runtime-disk-image" ''
              export PATH=${
                pkgs.lib.makeBinPath [
                  pkgs.coreutils
                  pkgs.dosfstools
                  pkgs.e2fsprogs
                  pkgs.findutils
                  pkgs.gptfdisk
                  pkgs.lkl
                  pkgs.mtools
                  pkgs.parted
                  pkgs.qemu-utils
                  pkgs.util-linux
                ]
              }:$PATH

              exec ${pkgs.bash}/bin/bash ${./build-runtime-disk-image.sh} "$@"
            '';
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
                imports = [ flake-config.flake.nixosModules.secureboot-explorer-daemon ];

                virtualisation = {
                  useBootLoader = true;
                  useEFIBoot = true;
                  useSecureBoot = true;
                  useDefaultFilesystems = false;
                  mountHostNixStore = true;
                  tpm.enable = true;
                  diskImage = diskImagePath;
                  efi.keepVariables = false;
                  efi.OVMF = pkgs.OVMFFull.fd;
                  fileSystems = {
                    "/" = {
                      device = "/dev/disk/by-label/nixos";
                      fsType = "ext4";
                    };
                    "/boot" = {
                      device = "/dev/disk/by-label/ESP";
                      fsType = "vfat";
                    };
                  };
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

                services.secureboot-explorer-daemon.enable = true;

                environment.systemPackages = [
                  bios-parser
                  ima-parser
                  secureboot-toolbox
                ]
                ++ (with pkgs; [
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
                ]);
              };

            testScript = ''
              import os
              import subprocess
              runtime_disk_image_cmd = ["${runtimeDiskImageBuilder}", machine.start_command._cmd, "${diskImagePath}"]
              runtime_disk_image_result = subprocess.run(
                  runtime_disk_image_cmd,
                  text=True,
                  stdout=subprocess.PIPE,
                  stderr=subprocess.STDOUT,
              )
              if runtime_disk_image_result.returncode != 0:
                  print(runtime_disk_image_result.stdout)
                  runtime_disk_image_result.check_returncode()
              runtime_disk_image = runtime_disk_image_result.stdout.strip().splitlines()[-1]
              os.environ["NIX_DISK_IMAGE"] = runtime_disk_image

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

              # === Goal 1: daemon must work through busctl ===

              machine.wait_until_succeeds("busctl --system call io.github.pineapplehunter.SecurebootExplorer /io/github/pineapplehunter/SecurebootExplorer io.github.pineapplehunter.SecurebootExplorer1 Authorize")

              bios_daemon_output = machine.succeed("busctl --system call io.github.pineapplehunter.SecurebootExplorer /io/github/pineapplehunter/SecurebootExplorer io.github.pineapplehunter.SecurebootExplorer1 ReadBiosEventLog")
              assert bios_daemon_output.strip(), "daemon returned an empty BIOS event log"

              ima_daemon_output = machine.succeed("busctl --system call io.github.pineapplehunter.SecurebootExplorer /io/github/pineapplehunter/SecurebootExplorer io.github.pineapplehunter.SecurebootExplorer1 ReadImaEventLog")
              assert "sha" in ima_daemon_output, f"daemon did not return an IMA hash algorithm: {ima_daemon_output}"

              pcr_daemon_output = machine.succeed("busctl --system call io.github.pineapplehunter.SecurebootExplorer /io/github/pineapplehunter/SecurebootExplorer io.github.pineapplehunter.SecurebootExplorer1 ReadTpmPcrs")
              assert pcr_daemon_output.strip(), "daemon returned empty PCR data"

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

              # === Goal 2: cross-reference must work through the daemon-backed app ===

              xref_output = machine.succeed("cross-reference-modules 2>&1 | tee /tmp/secureboot-toolbox-xref.json")
              machine.copy_from_machine("/tmp/secureboot-toolbox-xref.json")
              assert '"measured_and_loaded":["' in xref_output, f"expected at least one measured and loaded module, got: {xref_output}"
              assert '"hash_verified":[{' in xref_output, f"expected at least one verified module hash, got: {xref_output}"

              if machine.succeed("test -e /sys/kernel/security/tpm0/binary_bios_measurements && echo yes || echo no").strip() == "yes":
                  bios_output = machine.succeed("bios-parser /sys/kernel/security/tpm0/binary_bios_measurements 2>&1")
                  bios_lines = [l for l in bios_output.split("\n") if l.strip()]
                  assert len(bios_lines) >= 10, f"UEFI parser produced only {len(bios_lines)} lines, expected >= 10"
                  assert any("PCR" in line for line in bios_lines), f"UEFI entries missing PCR: {bios_output}"
                  assert "type=" in bios_output, "UEFI entries missing event type"

              machine.succeed("tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23")

            '';
          }
        )
        {
          inherit (config.packages)
            bios-parser
            ima-parser
            secureboot-toolbox
            ;
        };
  };
}
