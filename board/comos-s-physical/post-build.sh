#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
TARGET=$1
ROOT=$BR2_EXTERNAL_ELO_OS_PATH
case "$TARGET" in ""|/|"$ROOT") echo 'Invalid candidate TARGET_DIR' >&2; exit 1 ;; esac
[ -d "$TARGET/etc" ] && [ ! -L "$TARGET" ] && [ ! -L "$TARGET/etc" ] && [ ! -L "$TARGET/etc/init.d" ]
"$ROOT/board/comos-common/install-foundation.sh" "$TARGET" comos-s-physical
install -m 0644 "$ROOT/foundation/python/server_runtime.py" "$TARGET/usr/lib/comos/server_runtime.py"
install -m 0644 "$ROOT/foundation/python/server_roles.py" "$TARGET/usr/lib/comos/server_roles.py"
install -m 0644 "$ROOT/foundation/python/system_ab.py" "$TARGET/usr/lib/comos/system_ab.py"
install -m 0644 "$ROOT/foundation/python/system_generations.py" "$TARGET/usr/lib/comos/system_generations.py"
# Replace only Buildroot's known locked legacy operator (37), before mkusers
# creates the profile's distinct operator identity (1001). Refuse other collisions.
if [ -f "$TARGET/etc/passwd" ] && grep -q '^operator:' "$TARGET/etc/passwd"; then
    grep -qx 'operator:x:37:37:Operator:/var:/bin/false' "$TARGET/etc/passwd"
    grep -qx 'operator:x:37:' "$TARGET/etc/group"
    grep -Eq '^operator:[!*]:[^:]*:[^:]*:[^:]*:[^:]*:[^:]*:[^:]*:[^:]*$' "$TARGET/etc/shadow"
    for database in passwd group shadow; do
        sed -i '/^operator:/d' "$TARGET/etc/$database"
    done
fi
# Physical keyboard/monitor access complements the serial console.
if [ -f "$TARGET/etc/inittab" ] && ! grep -q '^tty1::respawn:' "$TARGET/etc/inittab"; then
    printf '\ntty1::respawn:/sbin/getty -L tty1 0 linux\n' >> "$TARGET/etc/inittab"
fi
# Upstream init scripts would bypass explicit SSH/firewall authorization.
rm -f "$TARGET/etc/init.d/S50sshd" "$TARGET/etc/init.d/S35nftables"
# Optional development disks are never selected automatically in this profile.
install -m 0755 "$ROOT/board/comos-s-physical/storage-init.sh" "$TARGET/etc/init.d/S35comos-data"
# Buildroot's skeleton may point /var/log at /tmp; give logs their own mount.
if [ -L "$TARGET/var/log" ]; then rm "$TARGET/var/log"; fi
mkdir -p "$TARGET/home/operator" "$TARGET/run/sshd" "$TARGET/var/log"
# DHCP owns a volatile resolver file; the system root remains read-only.
if [ -e "$TARGET/etc/resolv.conf" ] || [ -L "$TARGET/etc/resolv.conf" ]; then
    [ -L "$TARGET/etc/resolv.conf" ] && [ "$(readlink "$TARGET/etc/resolv.conf")" = ../run/resolv.conf ]
else
    ln -s ../run/resolv.conf "$TARGET/etc/resolv.conf"
fi
for binary in comos-core comos-pkg comos-cdk python3 openssl; do test -x "$TARGET/usr/bin/$binary"; done
PYTHONPATH="$ROOT/foundation/python" python3 -B "$ROOT/tests/comos/server-policy-check.py" "$BR2_CONFIG" "$TARGET"
