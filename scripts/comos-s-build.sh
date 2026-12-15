#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BR=$(realpath -m "${BUILDROOT_DIR:-$ROOT/.cache/buildroot-2026.08.1}")
OUT=$(realpath -m "${OUTPUT_DIR:-$ROOT/output/qemu-x86_64-comos-s-shared}")
[[ "$OUT" != "$ROOT" && "$OUT" != "$BR" && "$OUT" != / ]]
grep -qx 'export BR2_VERSION := 2026.08.1' "$BR/Makefile" || { echo 'Buildroot 2026.08.1 required' >&2; exit 1; }
PIN=$(git -C "$ROOT" rev-parse HEAD)
STAMP="$OUT/.comos-s-foundation-pin"
args=(-C "$BR" "O=$OUT" "BR2_EXTERNAL=$ROOT")
if [[ -e "$OUT/.config" ]]; then
    [[ -f "$STAMP" && $(cat "$STAMP") == "$PIN" ]] || { echo 'Choose a fresh OUTPUT_DIR' >&2; exit 1; }
else
    make "${args[@]}" comos_s_qemu_x86_64_defconfig
    printf '%s\n' "$PIN" > "$STAMP"
fi
for token in 'BR2_PACKAGE_COMOS_CORE=y' 'BR2_PACKAGE_COMOS_PKG=y' 'BR2_PACKAGE_COMOS_CDK=y' '# BR2_TARGET_GENERIC_REMOUNT_ROOTFS_RW is not set'; do
    grep -Fxq "$token" "$OUT/.config"
done
if grep -Eq '^BR2_PACKAGE_(QT6|COMOS_W_UI|XORG7|OPENSSH|DROPBEAR)=y' "$OUT/.config"; then echo 'Unexpected server package' >&2; exit 1; fi
make "${args[@]}" -j"${JOBS:-8}"
(cd "$OUT/images" && sha256sum bzImage rootfs.ext4 > COMOS-S-SHA256SUMS)
