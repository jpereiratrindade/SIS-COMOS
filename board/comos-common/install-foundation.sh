#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Install shared COMOS operational foundation files into a Buildroot TARGET_DIR.
set -eu

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 TARGET_DIR PROFILE_NAME" >&2
    exit 2
fi

TARGET=$1
PROFILE=$2
COMMON_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC="$COMMON_DIR/rootfs"

[ -d "$TARGET" ] || { echo "Missing target directory: $TARGET" >&2; exit 1; }
[ -f "$TARGET/etc/comos/profile.conf" ] || { echo "Missing $TARGET/etc/comos/profile.conf" >&2; exit 1; }
grep -q "^COMOS_PROFILE=${PROFILE}\$" "$TARGET/etc/comos/profile.conf" || {
    echo "profile.conf does not declare COMOS_PROFILE=$PROFILE" >&2
    exit 1
}

install -d -m 0755 "$TARGET/etc/comos" "$TARGET/etc/init.d" "$TARGET/usr/lib/comos" "$TARGET/usr/sbin" "$TARGET/usr/bin" "$TARGET/opt/comos-dev"
install -m 0644 "$SRC/usr/lib/comos/storage.sh" "$TARGET/usr/lib/comos/storage.sh"
install -m 0755 "$SRC/usr/sbin/comos-storage-mount" "$TARGET/usr/sbin/comos-storage-mount"
install -m 0755 "$SRC/usr/sbin/comos-devarea-mount" "$TARGET/usr/sbin/comos-devarea-mount"
install -m 0755 "$SRC/usr/sbin/comos-node-identity" "$TARGET/usr/sbin/comos-node-identity"
install -m 0755 "$SRC/etc/init.d/S35comos-data" "$TARGET/etc/init.d/S35comos-data"
install -m 0755 "$SRC/usr/bin/comos-status" "$TARGET/usr/bin/comos-status"

cat > "$TARGET/etc/comos/foundation.conf" <<EOF
FOUNDATION_SCHEMA=comos.foundation.v1
FOUNDATION_PROFILE=${PROFILE}
EOF
chmod 0644 "$TARGET/etc/comos/foundation.conf"

