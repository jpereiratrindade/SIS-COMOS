#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(realpath -m "${OUTPUT_DIR:-$ROOT/output/qemu-x86_64-comos-s-shared}")
[[ $# == 0 ]] || { echo 'No extra QEMU options: offline VM only'; exit 2; }
cd "$OUT/images"
sha256sum -c COMOS-S-SHA256SUMS
for path in bzImage rootfs.ext4 comos-s-data.ext4; do
    [[ -f "$path" && -s "$path" ]] || { echo "Missing regular image: $path"; exit 1; }
done
[[ ! -L comos-s-data.ext4 && ! comos-s-data.ext4 -ef rootfs.ext4 ]] || exit 1
DEV_DRIVE=()
if [[ -e comos-dev.ext4 || -L comos-dev.ext4 ]]; then
    [[ -f comos-dev.ext4 && -s comos-dev.ext4 && ! -L comos-dev.ext4 ]] || exit 1
    for other in bzImage rootfs.ext4 comos-s-data.ext4; do
        [[ ! comos-dev.ext4 -ef "$other" ]] || { echo 'Dev disk aliases another image' >&2; exit 1; }
    done
    DEV_DRIVE=(-drive file=comos-dev.ext4,format=raw,if=virtio,snapshot=off)
fi
ACCEL=tcg
if [[ -r /dev/kvm && -w /dev/kvm ]]; then ACCEL=kvm; fi
exec qemu-system-x86_64 -accel "$ACCEL" -m 2048 -smp 2 -vga none \
    -kernel bzImage -append 'rootwait root=/dev/vda console=ttyS0 ro' \
    -drive file=rootfs.ext4,format=raw,if=virtio,snapshot=on \
    -drive file=comos-s-data.ext4,format=raw,if=virtio,snapshot=off \
    "${DEV_DRIVE[@]}" \
    -nic none -display none -serial mon:stdio
