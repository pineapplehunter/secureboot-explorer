# Secure boot Explorer

It is often hard to grasp what secure boot performs on your system.
This program will show you visually what it does and measures.

## Features
- Shows the current secure boot status
- Shows the TPM PCR values
- Shows the IMA log in a easy to see list view
- Shows the uefi event log as a easy to see list view
- Check that the IMA log and event log match the current PCR values

## TODOs
- [ ] Add feature to create a TPM measurement Quote
- [ ] Add feature to add IMA log and file matching, especially for `init_module`, and integrity checking.
