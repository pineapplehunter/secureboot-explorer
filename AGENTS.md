## Project

SecureBoot Toolbox — GUI + CLI tools for parsing and exploring UEFI TPM boot logs, Linux IMA measurement files, and live TPM PCR values.

## Architecture

- **bios-parser/** — nom parser for UEFI binary BIOS measurements (`/sys/kernel/security/tpm0/binary_bios_measurements`)
- **ima-parser/** — nom parser for IMA measurement logs (`/sys/kernel/security/integrity/ima/binary_runtime_measurements`)
- **explorer-tauri/** — Tauri v2 desktop app with Svelte 5 frontend
  - `src/lib.rs` — app entry, Tauri builder with command handlers
  - `src/commands.rs` — 7 Tauri commands:
     - `load_uefi_log`, `load_ima_log` — read+parse measurement files from a root-launched backend
    - `read_tpm_pcrs` — PCR 0–23 via `tss-esapi` on `/dev/tpmrm0`
    - `save_ak(key_type)` — create+persist Attestation Key to `~/.local/share/secureboot-toolbox/ak.bin`
    - `create_tpm_quote(nonce, alg, key_type)` — TPM2_Quote with HMAC auth session, saves to timestamped file
    - `read_ek_cert` — read NV index `0x01C00002` (Endorsement Key certificate)
    - `cross_reference_modules` — cross-reference kernel modules (`/proc/modules`) against IMA log, with hash verification
  - `frontend/` — Svelte 5 + Tailwind CSS + Vite
    - Vertical sidebar nav with three tabs: UEFI Event Log, Linux IMA Log, TPM
    - Each tab has a PCR filter input
    - TPM tab: nonce/alg/key-type inputs + Quote/Save AK/EK Cert buttons
    - IMA tab: "Cross-Reference with Kernel Modules" button showing measured/loaded/unloaded
- Both parsers have a `bin/` CLI using `clap` derive with `--alg` flag
- **explorer/** (deprecated) — old GTK4 + libadwaita GUI, superseded by explorer-tauri

## Conventions

- TDD: synthetic test input first, then parser, verify against real binary files
- `cargo clippy` must pass with zero warnings
- Hash algorithm names in `HashAlgorithm` enum match Linux kernel's `hash_algo_name[]` exactly
- Library interface takes `HashAlgorithm` enum, not raw byte count
- No emoji in code or comments

## Key Decisions

- **`/dev/tpmrm0`** rather than `/dev/tpm0` (kernel resource manager avoids "device busy")
- **`PcrSlot` bit values**: `PcrSlot::try_from(1u32 << i)` (Slot0=1, Slot1=2, Slot2=4, ...)
- **Batch PCR reads in 8s**: `DigestList::MAX_SIZE = 8`, so `read_pcrs` iterates chunks of 8 PCRs at a time
- **Root escalation on launch via an in-tree Unix launcher**; the Tauri backend re-execs itself as root with `pkexec` when needed
- **AK auto-saved** to `~/.local/share/secureboot-toolbox/ak.bin` (marshalled `Public` struct); reuses same key on next quote
- **Quote auto-saved** to `~/.local/share/secureboot-toolbox/quote-{timestamp}.txt` (hex text format with qualifying_data, attestation, signature)
- **Auth sessions required** for Owner hierarchy operations; HMAC session (AES-256-CFB, SHA256) started before `CreatePrimary`
- **`tss-esapi` code isolated in `commands.rs`**; no `gtk4::prelude` conflicts since it's Tauri, not GTK
- **Module measurements**: `ima-buf` `init_module` entries use `event_name = "init_module"`; the module payload hash is carried in the `buf` field and is what `cross_reference_modules` compares against loaded modules.
- **Module hash verification**: `cross_reference_modules` matches loaded modules against `ima-buf` `init_module` `buf` hashes by hashing the on-disk `.ko` payload, decompressing `.ko.xz`/`.ko.zst`/`.ko.gz` first when needed. Supports SHA-1, SHA-2 (224/256/384/512), and SHA-3 (256/384/512). Modules where the `.ko` file is not found or algorithm is unsupported are reported separately.

### NixOS Test VM

- **`tests/nixos-test.nix`** — NixOS test via `pkgs.testers.nixosTest`
- **SecureBoot**: `virtualisation.useSecureBoot = true` with OVMF + systemd-boot; key enrollment via `sbctl create-keys && sbctl enroll-keys`
- **IMA**: kernel param `ima=on ima_policy=critical_data ima_template=ima-ng ima_hash=sha256`
- **TPM**: `virtualisation.tpm.enable = true` provisions swtpm-backed TPM 2.0
- **Verification**: SecureBoot `bootctl status`, IMA log parsed by `ima-parser`, UEFI event log parsed by `bios-parser`, PCR non-zero check (≥16/24)
- The test builds parser crates with `buildRustPackage` (runs unit tests during build), installs them in the VM, runs CLI against real and VM-generated logs, then runs `cargo test` inside the VM

## Build

```sh
# Tauri app (Rust backend)
nix develop -c cargo build --manifest-path explorer-tauri/Cargo.toml
nix develop -c cargo clippy --manifest-path explorer-tauri/Cargo.toml

# Frontend (inside explorer-tauri/frontend)
nix develop -c npm install
nix develop -c npm run build

# Full Tauri build
nix develop -c cargo tauri build  # from explorer-tauri/

# NixOS test
nix build .#checks.x86_64-linux.nixos-test
# or
nix flake check

# Old GTK app (deprecated)
nix develop -c cargo build --package explorer
```

Must be inside `nix develop -c` for pkg-config / gtk4 / libadwaita / tpm2-tss / webkitgtk_4_1 headers.

## Verification

- 16 tests: 5 bios-parser + 11 ima-parser, all pass
- Real test files at `binary_bios_measurements` (52589 B) and `binary_runtime_measurements` (41549 B, 296 entries)
- `cargo test --workspace` runs parser unit tests; `cargo test --manifest-path explorer-tauri/Cargo.toml` runs toolbox tests
