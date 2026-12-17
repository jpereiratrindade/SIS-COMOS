#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
TARGET=$1
ROOT=$BR2_EXTERNAL_ELO_OS_PATH
"$ROOT/board/comos-s-physical/post-build.sh" "$TARGET"
# Buildroot's generic target-finalize deletes *.cmake throughout /usr/share,
# after package hooks. Restore the verified package data into this disposable
# composition, never alter the original package target used by its receipt.
PACKAGE_TARGET=$(dirname -- "$BR2_CONFIG")/target
[ "$TARGET" != "$PACKAGE_TARGET" ] || { echo 'Use isolated development composition' >&2; exit 1; }
for data in "$PACKAGE_TARGET"/usr/share/cmake-*; do
    test -f "$data/Modules/CMakeUnixFindMake.cmake"
    install -d -m 0755 "$TARGET/usr/share/$(basename -- "$data")"
    cp -a "$data/." "$TARGET/usr/share/$(basename -- "$data")/"
done
install -m 0755 "$ROOT/board/comos-s-development/storage-init.sh" "$TARGET/etc/init.d/S35comos-data"
install -m 0755 "$ROOT/board/comos-s-development/boot-status.sh" "$TARGET/etc/init.d/S99comos-status"
# Policy is present only in the explicitly selected development profile.
install -d -m 0755 "$TARGET/etc/sudoers.d" "$TARGET/etc/profile.d"
printf 'Defaults env_reset\nDefaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\noperator ALL=(ALL:ALL) NOPASSWD: ALL\n' > "$TARGET/etc/sudoers.d/comos-development"
chmod 0440 "$TARGET/etc/sudoers.d/comos-development"
printf 'export COMOS_DEV_ROOT=/opt/comos-dev\nexport PATH=/opt/comos-dev/toolchains/bin:/usr/sbin:/usr/bin:/sbin:/bin\n' > "$TARGET/etc/profile.d/comos-development.sh"
# Batch SSH commands do not read login profiles. Stable launchers make the
# authorized SDK available there too, and fail visibly when it is not mounted.
for tool in cc gcc c++ g++ cpp ar as ld nm ranlib readelf strip objcopy objdump; do
    [ ! -e "$TARGET/usr/bin/$tool" ] || [ -L "$TARGET/usr/bin/$tool" ]
    rm -f "$TARGET/usr/bin/$tool"
    printf '#!/bin/sh\nexec /opt/comos-dev/toolchains/bin/%s "$@"\n' "$tool" > "$TARGET/usr/bin/$tool"
    chmod 0755 "$TARGET/usr/bin/$tool"
done
printf 'NAME="SIS-COMOS"\nID=sis-comos\nVERSION="COMOS-S-EXP02 development candidate"\nPRETTY_NAME="SIS-COMOS Server EXP02 development (candidate)"\n' > "$TARGET/etc/os-release"
for tool in git make cmake ctest curl comos-development-check; do test -x "$TARGET/usr/bin/$tool"; done
test -x "$TARGET/usr/bin/sudo"
test -s "$TARGET/etc/ssl/certs/ca-certificates.crt"
