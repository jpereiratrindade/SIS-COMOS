#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Static host policy check. Not boot, SSH authentication or hardware acceptance."""
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'foundation/python'))
from part_contracts import effective
from server_runtime import validate


def check(config, target=None):
    values = effective(Path(config))
    for key in ('BR2_x86_64', 'BR2_PACKAGE_COMOS_CORE', 'BR2_PACKAGE_COMOS_PKG', 'BR2_PACKAGE_COMOS_CDK',
                'BR2_PACKAGE_OPENSSH', 'BR2_PACKAGE_NFTABLES', 'BR2_TARGET_GRUB2_X86_64_EFI'):
        if values.get(key) != 'y': raise ValueError('Missing profile capability: '+key)
    if values.get('BR2_SYSTEM_DHCP', '""') != '""': raise ValueError('Implicit DHCP forbidden')
    for key in ('BR2_TARGET_ENABLE_ROOT_LOGIN', 'BR2_TARGET_GENERIC_REMOUNT_ROOTFS_RW'):
        if values.get(key, 'n') != 'n': raise ValueError('Protected base/root policy violated')
    # Kconfig reports architecture capabilities even when Qt is disabled.
    capabilities = {'BR2_PACKAGE_QT5_GL_AVAILABLE', 'BR2_PACKAGE_QT5_JSCORE_AVAILABLE',
                    'BR2_PACKAGE_QT6_ARCH_SUPPORTS', 'BR2_PACKAGE_QT6_GL_SUPPORTS'}
    for key, value in values.items():
        if key in capabilities: continue
        if value == 'y' and any(token in key for token in ('QT5', 'QT6', 'WESTON', 'XORG7', 'COMOS_W', 'SIS_GRAPH', 'DOCKER', 'PODMAN', 'LXC', 'CONTAINERD', 'DROPBEAR')):
            raise ValueError('Forbidden profile dependency: '+key)
    if target:
        target = Path(target)
        validate(json.loads((target/'etc/comos/server.json').read_text()))
        for path in ('etc/init.d/S50sshd', 'etc/init.d/S35nftables', 'usr/bin/weston', 'usr/bin/comos-w-ui'):
            if (target/path).exists(): raise ValueError('Unauthorized init/runtime component: '+path)
    return True


if __name__ == '__main__':
    try: check(*sys.argv[1:]); print('Static server policy OK; runtime pending')
    except (ValueError, OSError) as exc: sys.exit('REFUSED: '+str(exc))
