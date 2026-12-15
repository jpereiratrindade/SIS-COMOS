#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Non-destructive helper to create a dedicated executable dev area image (COMOS_DEV).
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DEFAULT_PROFILE=qemu-x86_64-comos-s-shared
[[ $(basename "$0") != native-w-devdisk.sh ]] || DEFAULT_PROFILE=qemu-x86_64-comos-w
OUT=$(realpath -m "${OUTPUT_DIR:-$ROOT/output/$DEFAULT_PROFILE}")
DEST="${1:-$OUT/images/comos-dev.ext4}"
[[ ! -e "$DEST" && ! -L "$DEST" ]] || { echo "Dev image exists; refusing overwrite: $DEST" >&2; exit 1; }
mkdir -p "$(dirname "$DEST")"
umask 077
STAGE=$(mktemp -d "$(dirname "$DEST")/.dev-tree.XXXXXX")
TMP=$(mktemp "$(dirname "$DEST")/.dev-image.XXXXXX")
trap 'rm -rf -- "$STAGE"; rm -f -- "$TMP"' EXIT
chmod 0755 "$STAGE"
printf 'COMOS_DEV_AREA_V1\n' > "$STAGE/.comos-dev-layout"
truncate -s 1024M "$TMP"
mkfs.ext4 -q -F -m 0 -L COMOS_DEV -E root_owner=0:0 -d "$STAGE" "$TMP"
ln -- "$TMP" "$DEST"
printf 'Created executable dev area disk: %s\n' "$DEST"

