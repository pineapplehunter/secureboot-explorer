#!/usr/bin/env bash
set -euo pipefail

start_script=${1:?usage: build-runtime-disk-image START_SCRIPT OUTPUT_PATH}
qcow2_disk=${2:?usage: build-runtime-disk-image START_SCRIPT OUTPUT_PATH}

workdir=$(mktemp -d "${TMPDIR:-/tmp}/secureboot-toolbox-vm.XXXXXXXXXX")
root="$workdir/root"
mkdir -p "$root"
chmod 755 "$workdir"

sum_lines() {
  local acc=0
  while read -r number; do
    acc=$((acc + number))
  done
  printf '%s\n' "$acc"
}

round_to_nearest() {
  local value=$1
  local block_size=$2
  printf '%s\n' $(( (value / block_size + 1) * block_size ))
}

sectors_to_kilobytes() {
  local sectors=$1
  printf '%s\n' $(( (sectors * 512) / 1024 ))
}

compute_fudge() {
  local size=$1
  printf '%s\n' $(( size * 52 / 1000 ))
}

system_path=
for ref in /nix/store/*-nixos-system-*-test; do
  if [[ -e "$ref/boot.json" && -e "$ref/kernel" && -e "$ref/initrd" ]]; then
    system_path=$ref
    break
  fi
done

if [[ -z "$system_path" ]]; then
  printf 'failed to find nixos-system reference for %s\n' "$start_script" >&2
  exit 1
fi

mkdir -p \
  "$root/etc" \
  "$root/nix/store" \
  "$root/nix/var/nix/profiles"

touch "$root/etc/NIXOS"
ln -sfn "$system_path" "$root/nix/var/nix/profiles/system"

mkdir -p \
  "$root/boot/EFI/BOOT" \
  "$root/boot/EFI/nixos" \
  "$root/boot/EFI/systemd" \
  "$root/boot/loader/entries"

cp "$system_path/sw/lib/systemd/boot/efi/systemd-bootx64.efi" \
  "$root/boot/EFI/systemd/systemd-bootx64.efi"
cp "$system_path/sw/lib/systemd/boot/efi/systemd-bootx64.efi" \
  "$root/boot/EFI/BOOT/BOOTX64.EFI"
cp "$(readlink -f "$system_path/kernel")" "$root/boot/EFI/nixos/bzImage.efi"
cp "$(readlink -f "$system_path/initrd")" "$root/boot/EFI/nixos/initrd.efi"

cat > "$root/boot/loader/loader.conf" <<EOF
default secureboot-toolbox.conf
timeout 0
editor no
EOF

cat > "$root/boot/loader/entries/secureboot-toolbox.conf" <<EOF
title SecureBoot Toolbox Test
linux /EFI/nixos/bzImage.efi
initrd /EFI/nixos/initrd.efi
options init=$system_path/init $(cat "$system_path/kernel-params")
EOF

raw_disk="$workdir/nixos.raw"

boot_size=$(( 256 * 1024 * 1024 ))
boot_size_mib=$(( boot_size / 1024 / 1024 ))
gpt_space=$(( 512 * 34 ))
reserved_space=$(( gpt_space + boot_size ))

disk_usage=$(
  cd "$root"
  find . ! -type d -print0 |
    du --files0-from=- --apparent-size --count-links --block-size 4096 |
    cut -f1 |
    sum_lines
)

num_inodes=$(
  cd "$root"
  find . | wc -l
)

disk_usage=$(( (disk_usage + 2 * num_inodes) * 4096 ))
fudge=$(compute_fudge "$disk_usage")
required_filesystem_space=$(( disk_usage + fudge ))
required_filesystem_space=$(round_to_nearest "$required_filesystem_space" 4096)
minimum_filesystem_space=$(( 512 * 1024 * 1024 ))
if (( required_filesystem_space < minimum_filesystem_space )); then
  required_filesystem_space=$minimum_filesystem_space
fi
disk_size=$(( required_filesystem_space + reserved_space ))
disk_size=$(round_to_nearest "$disk_size" 1048576)

qemu-img create -f raw "$raw_disk" "$disk_size"
rm -f "$qcow2_disk"

parted --script "$raw_disk" -- \
  mklabel gpt \
  mkpart ESP fat32 8MiB "${boot_size_mib}MiB" \
  set 1 boot on \
  align-check optimal 1 \
  mkpart primary ext4 "${boot_size_mib}MiB" 100% \
  align-check optimal 2 \
  print

sgdisk \
  --disk-guid=97FD5997-D90B-4AA3-8D16-C1723AEA73C \
  --partition-guid=1:1C06F03B-704E-4657-B9CD-681A087A2FDC \
  --partition-guid=2:F222513B-DED1-49FA-B591-20CE86A2FE7F \
  "$raw_disk"

partx_output=$(partx "$raw_disk" -o START,SECTORS --nr 2 --pairs)
START=${partx_output#*START=}
START=${START%% *}
START=${START//\"/}
SECTORS=${partx_output#*SECTORS=}
SECTORS=${SECTORS%% *}
SECTORS=${SECTORS//\"/}

mkfs.ext4 \
  -b 4096 \
  -F \
  -L nixos \
  "$raw_disk" \
  -E offset=$(( START * 512 )) \
  "$(sectors_to_kilobytes "$SECTORS")K"

mkfs.vfat \
  --offset=$(( 8 * 1024 * 1024 / 512 )) \
  -n ESP \
  "$raw_disk"

shopt -s nullglob
root_entries=("$root"/*)
if ((${#root_entries[@]} == 0)); then
  printf 'root tree is unexpectedly empty\n' >&2
  exit 1
fi

cptofs -p -P 2 -t ext4 -i "$raw_disk" "${root_entries[@]}" / || exit 1

boot_entries=("$root"/boot/*)
if ((${#boot_entries[@]} > 0)); then
  esp_offset=$(( 8 * 1024 * 1024 ))
  mcopy -sp -i "${raw_disk}@@${esp_offset}" "${boot_entries[@]}" ::/
fi

qemu-img convert -f raw -O qcow2 "$raw_disk" "$qcow2_disk"
printf '%s\n' "$qcow2_disk"
