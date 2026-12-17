# SPDX-License-Identifier: GPL-3.0-only
"""Offline installation planning. No device opening, formatting or deployment."""
import hashlib
import json
import uuid

MIB = 1024**2
GIB = 1024**3


def plan(inventory, serial):
    if inventory.get('schema') != 'comos.target.inventory.v1' or inventory.get('uefi') is not True:
        raise ValueError('Explicit UEFI target inventory required')
    observation = inventory['disks']
    if observation['exit_code'] != 0:
        raise ValueError('Successful disk inventory required')
    disks = [disk for disk in observation['value']['blockdevices'] if disk.get('type') == 'disk' and disk.get('tran') in ('sata', 'nvme')]
    matches = [disk for disk in disks if disk.get('serial') == serial]
    if not serial or len(matches) != 1:
        raise ValueError('Destination serial must identify exactly one internal disk')
    disk = matches[0]
    size = disk['size']
    if type(size) is not int or size < 80*GIB:
        raise ValueError('Development profile requires at least 80 GiB')
    if not disk.get('model') or not disk.get('path', '').startswith('/dev/'):
        raise ValueError('Incomplete destination identity')
    # Four filesystems retain the foundation separation: data noexec, dev exec.
    # Leave both ends available for aligned GPT headers and the final backup GPT.
    layout = []
    offset = MIB
    for name, length, fs, mount, options in (
        ('esp', 512*MIB, 'vfat', '/boot/efi', 'ro,nosuid,nodev,noexec'),
        ('system', 4*GIB, 'ext4', '/', 'ro'),
        ('data', 32*GIB, 'ext4', '/data', 'rw,nosuid,nodev,noexec'),
        ('development', (size//MIB)*MIB-MIB-(MIB+512*MIB+4*GIB+32*GIB), 'ext4', '/opt/comos-dev', 'rw,nosuid,nodev'),
    ):
        layout.append(dict(name=name, offset_bytes=offset, size_bytes=length,
                           filesystem=fs, mountpoint=mount, options=options,
                           partuuid=str(uuid.uuid4()), fsuuid=str(uuid.uuid4()) if fs == 'ext4' else None))
        offset += length
    return {
        'schema': 'comos.install.plan.v1',
        'state': 'PLANNED_ONLY',
        'inventory_sha256': hashlib.sha256(json.dumps(inventory, sort_keys=True).encode()).hexdigest(),
        'destination': {key: disk[key] for key in ('path', 'size', 'model', 'serial')},
        'existing_layout': disk.get('children', []),
        'excluded_disks': [{key: other.get(key) for key in ('path', 'size', 'model', 'serial')} for other in disks if other is not disk],
        'partitions': layout,
        'requires_offline_installation': True,
        'changes_applied': False,
        'gates': ['candidate-image-built-and-hashed', 'virtual-install-and-recovery-accepted',
                  'fresh-destination-identity-check', 'explicit-destruction-authorization',
                  'offline-destination-not-mounted', 'physical-boot-without-usb',
                  'physical-network-dns-https-ssh', 'physical-development-and-persistence'],
    }
