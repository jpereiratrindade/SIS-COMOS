#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
# Incremental, file-only continuation on the agreed Fedora test PC.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "$0")/.." && pwd)
[ "$ROOT" = /home/jpereiratrindade/dev/cpp/SIS-COMOS ]
[ "$(id -u)" -ne 0 ]
STAGE="$HOME/comos-staging/exp02"
OUT="$ROOT/output/comos-s-development-exp02"
exec 9>"$STAGE/resume-exp02.lock"
flock -n 9
status() { printf '%s\n' "$1" > "$STAGE/resume-exp02-status.tmp"; mv "$STAGE/resume-exp02-status.tmp" "$STAGE/resume-exp02-status.txt"; }
trap 'status "FAILED_EXIT_$?; inspect resume-exp02.log; no physical writes authorized"' EXIT
cd "$ROOT"
export PATH="$STAGE/build-host-root/usr/bin:$STAGE/host-tools:$PATH"
export BISON_PKGDATADIR="$STAGE/build-host-root/usr/share/bison"
status STOPPING_PRIVATE_VMS
for name in vm-normal-02 offline-vm-02; do
    if [ -S "$STAGE/$name/qmp.sock" ]; then
        python3 -B scripts/comos-s-development-vm.py --directory "$STAGE/$name" stop
    fi
done
PREVIOUS="$OUT/pre-minimal-python-crc-generation-03"
[ ! -e "$PREVIOUS" ]
mkdir -m 0700 "$PREVIOUS"
for name in rootfs.ext2 comos-s-esp.vfat comos-s-data.ext4 comos-s-dev.ext4 comos-s-installed.img installation-manifest.json installer; do
    mv "$OUT/images/$name" "$PREVIOUS/"
done
cp --reflink=auto "$STAGE/vm-normal-02/disk.qcow2" "$STAGE/vm-normal-02/disk.before-crc-relocation.qcow2"
qemu-img rebase -u -f qcow2 -F raw -b "$PREVIOUS/comos-s-installed.img" "$STAGE/vm-normal-02/disk.qcow2"
status REBUILDING_IMAGE_ONLY
python3 -B scripts/comos-s-development --allow-broad-build run image > "$STAGE/build-image-04.log" 2>&1
status COMPOSING_OFFLINE_MEDIA_03
python3 -B scripts/comos-s-offline-media.py --directory "$STAGE/offline-media-03" --media-size-bytes 15472047104 > "$STAGE/offline-media-03-build.log" 2>&1
status VERIFYING_AND_BOOTING_OFFLINE_VM_03
python3 -B scripts/comos-s-offline-vm.py --media "$STAGE/offline-media-03" --directory "$STAGE/offline-vm-03" > "$STAGE/offline-vm-03-launch.log" 2>&1
status WAITING_FOR_READ_ONLY_PREFLIGHT
for attempt in $(seq 1 48); do
    if grep -q 'COMOS_OFFLINE_READY; preflight passed' "$STAGE/offline-vm-03/serial.log"; then
        status FILE_REHEARSAL_PASSED_PHYSICAL_WRITES_NOT_AUTHORIZED
        trap - EXIT
        exit 0
    fi
    if grep -Eq '^(OFFLINE REFUSED/FAILED|Traceback)' "$STAGE/offline-vm-03/serial.log"; then
        exit 2
    fi
    sleep 5
done
exit 3
