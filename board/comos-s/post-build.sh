#!/bin/sh
set -eu
TARGET=$1
mkdir -p "$TARGET/data" "$TARGET/dev/shm" "$TARGET/run" "$TARGET/var/lib"
"$BR2_EXTERNAL_ELO_OS_PATH/board/comos-common/install-foundation.sh" "$TARGET" comos-s-qemu
for binary in comos-core comos-pkg comos-cdk python3 openssl; do
    test -x "$TARGET/usr/bin/$binary"
done
test -f "$TARGET/usr/lib/comos/pkg_manager.py"
test -f "$TARGET/usr/lib/comos/dev_workspace.py"
grep -q '^# BR2_TARGET_GENERIC_REMOUNT_ROOTFS_RW is not set$' "$BR2_CONFIG"
test ! -e "$TARGET/usr/bin/comos-w-ui"
