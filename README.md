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

## TODO
- Move privileged reads into a small root-owned system D-Bus daemon.
- The daemon should only return raw TPM PCR data, BIOS event log bytes, and IMA event log bytes.
- Keep parsing and display logic in the application.
- Pass the IMA hash algorithm back to the application if it is needed for parsing.
- Do not add TPM quote generation or verification to the daemon for now.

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

## IMA Module Cross-Reference

The IMA tab compares currently loaded modules from `/proc/modules` with IMA `ima-buf` `init_module` measurements. The raw JSON uses these buckets:

- `measured_and_loaded`: loaded module hash was found in the IMA `init_module` measurements.
- `measured_not_loaded`: IMA measured a module hash that maps to a module file, but that module is not currently loaded.
- `loaded_not_in_ima_log`: module is currently loaded and was found on disk, but none of its computed candidate hashes were found in the IMA `init_module` measurements.
- `hash_skipped`: module hash could not be computed.

With `ima_policy=critical_data`, IMA records the `init_module` syscall buffer path. The separate `MODULE_CHECK` hook used by file-descriptor module loads (`finit_module`) requires a policy such as `ima_policy=tcb` or an equivalent custom IMA policy. The app includes both raw compressed module hashes and decompressed module hashes in `computed_candidates` to make this auditable.

## Project Structure

- `bios-parser/` — nom parser for UEFI binary BIOS event logs
- `ima-parser/` — nom parser for IMA measurement logs
- `explorer-tauri/` — Tauri v2 desktop app (Rust backend + Svelte 5 frontend)
- `tests/nixos-test.nix` — NixOS VM test with swtpm, SecureBoot, and IMA
- `explorer/` — (deprecated) old GTK4 + libadwaita GUI
