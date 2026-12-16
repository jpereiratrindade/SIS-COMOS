#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
ROOT=$BR2_EXTERNAL_ELO_OS_PATH
# These paths are Buildroot output files only. No block-device target is accepted.
for image in comos-s-esp.vfat comos-s-disk.img; do
    [ ! -L "$BINARIES_DIR/$image" ] && { [ ! -e "$BINARIES_DIR/$image" ] || [ -f "$BINARIES_DIR/$image" ]; }
done
[ ! -L "$BINARIES_DIR/efi-part/EFI/BOOT/grub.cfg" ]
[ -f "$BINARIES_DIR/bzImage" ] && [ -f "$BINARIES_DIR/rootfs.ext2" ]
[ -f "$BINARIES_DIR/efi-part/EFI/BOOT/bootx64.efi" ]
install -m 0644 "$ROOT/board/comos-s-physical/grub.cfg" "$BINARIES_DIR/efi-part/EFI/BOOT/grub.cfg"
WORK=$(mktemp -d "$BUILD_DIR/comos-s-genimage.XXXXXX")
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
mkdir "$WORK/root"
PATH="$HOST_DIR/bin:$HOST_DIR/sbin:$PATH" genimage \
    --rootpath "$WORK/root" --tmppath "$WORK/tmp" \
    --inputpath "$BINARIES_DIR" --outputpath "$BINARIES_DIR" \
    --config "$ROOT/board/comos-s-physical/genimage.cfg"
(cd "$BINARIES_DIR" && sha256sum bzImage rootfs.ext2 comos-s-esp.vfat comos-s-disk.img > COMOS-S-PHYSICAL-SHA256SUMS)
