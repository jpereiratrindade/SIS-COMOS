#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Resolve COMOS Kconfig against the same Buildroot version as ELO-OS."""
import os
from pathlib import Path
import subprocess
import tempfile
ROOT = Path(__file__).resolve().parents[2]
BR = Path(os.environ.get('BUILDROOT_DIR', ROOT/'.cache/buildroot-2026.08.1')).resolve()
if not (BR/'Makefile').is_file() or 'export BR2_VERSION := 2026.08.1\n' not in (BR/'Makefile').read_text():
    raise SystemExit('Buildroot 2026.08.1 required; set BUILDROOT_DIR')
with tempfile.TemporaryDirectory(prefix='comos-config-') as tmp:
    subprocess.run(['make','-C',str(BR),f'O={tmp}',f'BR2_EXTERNAL={ROOT}','elo_qemu_x86_64_comos_defconfig'],check=True)
    config=set((Path(tmp)/'.config').read_text().splitlines())
    required={'BR2_x86_64=y','BR2_INSTALL_LIBSTDCPP=y','BR2_PACKAGE_COMOS_CORE=y','BR2_TARGET_GENERIC_HOSTNAME="comos"','BR2_TARGET_ROOTFS_EXT2_4=y','# BR2_TARGET_GENERIC_REMOUNT_ROOTFS_RW is not set'}
    forbidden={'BR2_PACKAGE_QT6=y','BR2_PACKAGE_ELO_CLIENT=y','BR2_PACKAGE_DOCKER_ENGINE=y','BR2_PACKAGE_CONTAINERD=y','BR2_PACKAGE_RUNC=y','BR2_PACKAGE_DROPBEAR=y','BR2_PACKAGE_OPENSSH=y','BR2_PACKAGE_NVIDIA_DRIVER=y'}
    if required-config or forbidden&config:
        raise SystemExit(f'missing: {required-config}; forbidden: {forbidden&config}')
    print('PASS COMOS Kconfig (not build or boot)')
