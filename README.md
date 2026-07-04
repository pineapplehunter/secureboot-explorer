# SecureBoot Toolbox

GUI + CLI tools for parsing and exploring UEFI TPM boot logs, Linux IMA measurement files, and live TPM PCR values.

## Features
- Shows the current secure boot status
- Shows the TPM PCR values
- Shows the IMA log in an easy-to-see list view
- Shows the UEFI event log as a list view
- Create TPM Attestation Keys (AK)
- Create TPM Quote signatures over selected PCR values
- Read Endorsement Key (EK) Certificate from TPM
- Cross-reference kernel modules against IMA `init_module` measurements by hashing compressed `.ko.xz`/`.ko.zst`/`.ko.gz` modules
- NixOS test VM with SecureBoot + IMA + swtpm for integration testing

## Build

### Tauri app
```sh
nix develop -c cargo build --package secureboot-toolbox
cd explorer-tauri/frontend && nix develop -c npm install && nix develop -c npm run build
```

### NixOS integration test
```sh
nix build .#checks.x86_64-linux.nixos-test
```

## Project Structure

- `bios-parser/` — nom parser for UEFI binary BIOS event logs
- `ima-parser/` — nom parser for IMA measurement logs
- `explorer-tauri/` — Tauri v2 desktop app (Rust backend + Svelte 5 frontend)
- `tests/nixos-test.nix` — NixOS VM test with swtpm, SecureBoot, and IMA
- `explorer/` — (deprecated) old GTK4 + libadwaita GUI
