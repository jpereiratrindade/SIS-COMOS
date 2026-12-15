#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=$(realpath -m "${OUTPUT_DIR:-$ROOT/output/qemu-x86_64-comos-s-shared}")
[[ -f "$OUT/images/COMOS-S-SHA256SUMS" ]] || { echo 'Build first'; exit 1; }
DEST="$OUT/images/comos-s-data.ext4"
[[ ! -e "$DEST" && ! -L "$DEST" ]] || { echo 'Data image exists; never overwrite'; exit 1; }
umask 077
STAGE=$(mktemp -d "$OUT/images/.data-tree.XXXXXX")
TMP=$(mktemp "$OUT/images/.data-image.XXXXXX")
trap 'rm -rf -- "$STAGE"; rm -f -- "$TMP"' EXIT
chmod 0755 "$STAGE"
printf 'COMOS_S_DATA_V1\n' > "$STAGE/.comos-s-layout"
truncate -s 512M "$TMP"
mkfs.ext4 -q -F -m 0 -L COMOS_S_DATA -E root_owner=0:0 -d "$STAGE" "$TMP"
python3 - "$TMP" <<'PY'
import os,sys
with open(sys.argv[1],'rb') as f: os.fsync(f.fileno())
PY
ln -- "$TMP" "$DEST"
python3 - "$OUT/images" <<'PY'
import os,sys
fd=os.open(sys.argv[1],os.O_DIRECTORY);os.fsync(fd);os.close(fd)
PY
printf 'Created dedicated VM data disk: %s\n' "$DEST"
