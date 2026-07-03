## Project

SecureBoot Toolbox — GUI + CLI tools for parsing and exploring UEFI TPM boot logs, Linux IMA measurement files, and live TPM PCR values.

## Architecture

- **bios-parser/** — nom parser for UEFI binary BIOS measurements (`/sys/kernel/security/tpm0/binary_bios_measurements`)
- **ima-parser/** — nom parser for IMA measurement logs (`/sys/kernel/security/ima/binary_runtime_measurements`)
- **explorer/** — GTK4 + libadwaita GUI with three tabs (UEFI Event Log, Linux IMA Log, TPM)
- Both parsers have a `bin/` CLI using `clap` derive with `--alg` flag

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
- **Root escalation via `sudo cat`** only, GUI stays as normal user on Wayland
- **`pkexec` removed** — broke Wayland; `sudo -v` at startup caches credentials
- **No split pane** — single-column flat list of `AdwActionRow` rows with boxed-list CSS
- **No `glib::clone!` macro** — incompatible with glib 0.22; use manual `Rc::clone + downgrade/upgrade`
- **TPM tab uses `tss-esapi`** live PCR reads, not the BIOS event log file
- **`tss-esapi` code in nested `tpm_reader` module** to avoid method name conflicts with `gtk4::prelude::*`
- **TPM Quote** creates an unrestricted RSA signing key on-the-fly in the Owner hierarchy, calls `TPM2_Quote`, displays attestation + signature hex in an AlertDialog
- **Auth sessions required** for Owner hierarchy operations; `create_quote` starts an HMAC session before `CreatePrimary`
- **`execute_with_sessions` pattern** for commands needing password authorization on session1 (Owner hierarchy)
- **AK auto-saved** to `~/.local/share/secureboot-toolbox/ak.bin` (marshalled `Public` struct); reuses same key on next quote
- **Quote auto-saved** to `~/.local/share/secureboot-toolbox/quote-{timestamp}.txt` (hex text format with qualifying_data, attestation, signature)

## Build

```sh
nix develop -c cargo build --package explorer
nix develop -c cargo clippy --package explorer
```

Must be inside `nix develop -c` for pkg-config / gtk4 / libadwaita / tpm2-tss headers.

## Verification

- 16 tests: 5 bios-parser + 11 ima-parser, all pass
- Real test files at `binary_bios_measurements` (52589 B) and `binary_runtime_measurements` (41549 B, 296 entries)
