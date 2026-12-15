#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
target=${1:?Buildroot target directory required}
# Reuse only the storage mechanism, not the graphical appliance overlay.
install -d -m 0755 "$target/data"
install -m 0644 "$ROOT/board/elo/appliance/rootfs-overlay/etc/fstab" "$target/etc/fstab"
install -m 0755 "$ROOT/board/elo/appliance/rootfs-overlay/etc/init.d/S35elo-data" "$target/etc/init.d/S35elo-data"
test -x "$target/usr/bin/comos-core"
if grep -Eq '^[^#].*mount -o remount,rw /$' "$target/etc/inittab"; then
  echo 'COMOS must not remount root read-write' >&2; exit 1
fi
