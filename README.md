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
- Cross-reference kernel modules against IMA `init_module` measurements by hashing `.ko` files and decompressed `.ko.xz`/`.ko.zst`/`.ko.gz` modules
- NixOS test VM with SecureBoot + IMA + swtpm for integration testing

## Architecture
- `secureboot-explorer-daemon/` is the root-owned p2p D-Bus daemon.
- `secureboot-explorer/` is the Tauri v2 desktop app and CLI.
- The daemon exposes raw BIOS event log bytes, raw IMA measurement bytes, and PCR reads over a Unix socket at `/run/secureboot-explorer/daemon.sock`.
- The app keeps parsing, TPM quote/AK logic, and kernel module cross-reference logic.
- Module hash lookup uses a SQLite cache plus on-disk reads, with decompression handled in Rust.

## Build

### Tauri app
```sh
nix develop -c cargo build --manifest-path secureboot-explorer/Cargo.toml
nix develop -c cargo clippy --manifest-path secureboot-explorer/Cargo.toml --all-targets -- -D warnings

# Frontend
cd secureboot-explorer/frontend && nix develop -c npm install && nix develop -c npm run build
```

### NixOS integration test
```sh
nix build .#checks.x86_64-linux.nixos-test
```

### Daemon
```sh
nix develop -c cargo build --manifest-path secureboot-explorer-daemon/Cargo.toml
```

## IMA Module Cross-Reference

The IMA tab compares currently loaded modules from `/proc/modules` with IMA `ima-buf` `init_module` measurements. The matcher:

- reads the module file once through a buffered reader
- hashes the raw `.ko` payload
- optionally hashes the decompressed payload via a compression strategy object
- caches both compressed and decompressed digests in SQLite

The raw JSON uses these buckets:

- `measured_and_loaded`: loaded module hash was found in the IMA `init_module` measurements.
- `measured_not_loaded`: IMA measured a module hash that maps to a module file, but that module is not currently loaded.
- `loaded_not_in_ima_log`: module is currently loaded and was found on disk, but none of its computed candidate hashes were found in the IMA `init_module` measurements.
- `hash_skipped`: module hash could not be computed.

With `ima_policy=critical_data`, IMA records the `init_module` syscall buffer path. The separate `MODULE_CHECK` hook used by file-descriptor module loads (`finit_module`) requires a policy such as `ima_policy=tcb` or an equivalent custom IMA policy. The app includes both raw compressed module hashes and decompressed module hashes in `computed_candidates` to make this auditable.

## Project Structure

- `bios-parser/` — nom parser for UEFI binary BIOS event logs
- `ima-parser/` — nom parser for IMA measurement logs
- `secureboot-explorer/` — Tauri v2 desktop app and CLI (Rust backend + Svelte 5 frontend)
- `secureboot-explorer-daemon/` — root-owned p2p D-Bus daemon for privileged reads
- `tests/nixos-test.nix` — NixOS VM test with swtpm, SecureBoot, and IMA
- `explorer/` — (deprecated) old GTK4 + libadwaita GUI
