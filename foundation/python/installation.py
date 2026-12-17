# SPDX-License-Identifier: GPL-3.0-only
"""Verified offline installation primitives; physical deployment is always explicit.

create_file touches only a new regular image. install_disk requires local root,
the agreed serial repeated as erase authorization, an externally pinned manifest
hash, no mounted children/holders/swap, a 512-byte logical sector disk and trusted
filesystem utilities. It is not a transactional OS update or secure erasure.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import time
import uuid
import binascii

SECTOR = 512
ENTRY_COUNT = 128
ENTRY_SIZE = 128
CHUNK = 1024**2
COMPONENTS = {'esp': 'comos-s-esp.vfat', 'system': 'rootfs.ext2',
              'data': 'comos-s-data.ext4', 'development': 'comos-s-dev.ext4'}
TYPES = {'esp': 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b',
         'system': '44479540-f297-41b2-9af7-d131d5f0458a',
         'data': '0fc63daf-8483-4772-8e79-3d69d8477de4',
         'development': '0fc63daf-8483-4772-8e79-3d69d8477de4'}


def sha(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_layout(plan):
    if plan.get('schema') != 'comos.install.plan.v1' or plan.get('changes_applied') is not False:
        raise ValueError('Unapplied installation plan required')
    size = plan['destination']['size']
    if type(size) is not int or size % SECTOR or size < 16*CHUNK:
        raise ValueError('Invalid 512-byte sector destination size')
    if not plan['destination'].get('serial') or not plan['destination'].get('model'):
        raise ValueError('Complete destination identity required')
    parts = plan['partitions']
    if len(parts) != 4 or [p['name'] for p in parts] != list(COMPONENTS):
        raise ValueError('Exactly the four reviewed partitions are required')
    seen = set(); filesystem_ids = set(); end = 34*SECTOR
    for part in parts:
        identifier = str(uuid.UUID(part['partuuid']))
        if identifier in seen or uuid.UUID(identifier).int == 0: raise ValueError('Duplicate or nil partition UUID')
        seen.add(identifier)
        if part['name'] != 'esp':
            filesystem_id = str(uuid.UUID(part['fsuuid']))
            if filesystem_id in filesystem_ids or uuid.UUID(filesystem_id).int == 0:
                raise ValueError('Duplicate or nil filesystem UUID')
            filesystem_ids.add(filesystem_id)
        offset, length = part['offset_bytes'], part['size_bytes']
        if (type(offset) is not int or type(length) is not int or offset % CHUNK or length % CHUNK
                or length <= 0 or offset < end or offset+length > size-33*SECTOR):
            raise ValueError('Overlapping, unaligned or out-of-bounds partitions')
        end = offset+length
    return size


def gpt_records(plan):
    size = validate_layout(plan); sectors = size//SECTOR
    table = bytearray(ENTRY_COUNT*ENTRY_SIZE)
    for index, part in enumerate(plan['partitions']):
        first = part['offset_bytes']//SECTOR
        last = (part['offset_bytes']+part['size_bytes'])//SECTOR-1
        name = part['name'].encode('utf-16-le').ljust(72, b'\0')
        table[index*ENTRY_SIZE:(index+1)*ENTRY_SIZE] = struct.pack('<16s16sQQQ72s',
            uuid.UUID(TYPES[part['name']]).bytes_le, uuid.UUID(part['partuuid']).bytes_le, first, last, 0, name)
    table_crc = binascii.crc32(table)
    disk_guid = uuid.uuid5(uuid.NAMESPACE_OID, json.dumps(plan, sort_keys=True)).bytes_le
    def header(current, backup, table_lba):
        values = (b'EFI PART', 0x10000, 92, 0, 0, current, backup, 34, sectors-34,
                  disk_guid, table_lba, ENTRY_COUNT, ENTRY_SIZE, table_crc)
        data = bytearray(struct.pack('<8sIIIIQQQQ16sQIII', *values))
        struct.pack_into('<I', data, 16, binascii.crc32(data))
        return bytes(data).ljust(SECTOR, b'\0')
    mbr = bytearray(SECTOR)
    mbr[446:462] = struct.pack('<B3sB3sII', 0, b'\x00\x02\x00', 0xee, b'\xff\xff\xff', 1, min(sectors-1, 0xffffffff))
    mbr[510:512] = b'\x55\xaa'
    # Publish backup GPT before primary GPT. This is not an atomic installation.
    return [(size-33*SECTOR, bytes(table)), (size-SECTOR, header(sectors-1, 1, sectors-33)),
            (2*SECTOR, bytes(table)), (SECTOR, header(1, sectors-1, 2)), (0, bytes(mbr))]


def load_bundle(directory, expected_manifest):
    directory = Path(directory).resolve()
    manifest = directory/'installation-manifest.json'
    if manifest.is_symlink() or not manifest.is_file() or sha(manifest) != expected_manifest:
        raise ValueError('Externally pinned installation manifest hash mismatch')
    value = json.loads(manifest.read_text())
    if value.get('schema') != 'comos.install.bundle.v1': raise ValueError('Unsupported installation bundle')
    validate_layout(value['plan'])
    if set(value['artifacts']) != set(COMPONENTS.values()) | {'bzImage'}:
        raise ValueError('Unexpected installation artifact set')
    for name, info in value['artifacts'].items():
        path = directory/name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != info['size_bytes'] or sha(path) != info['sha256']:
            raise ValueError('Artifact integrity mismatch: '+name)
    for part in value['plan']['partitions']:
        info = value['artifacts'][COMPONENTS[part['name']]]
        if not 0 < info['size_bytes'] <= part['size_bytes']: raise ValueError('Component does not fit partition')
    if 'installer_code' in value:
        if set(value['installer_code']) != {'installer/scripts/comos-s-install.py', 'installer/foundation/python/installation.py'}:
            raise ValueError('Unexpected installer code set')
        for name, expected in value['installer_code'].items():
            path = directory/name
            if path.is_symlink() or not path.is_file() or sha(path) != expected:
                raise ValueError('Installer code integrity mismatch')
    return directory, value


def range_sha(fd, offset, length):
    digest = hashlib.sha256()
    while length:
        data = os.pread(fd, min(CHUNK, length), offset)
        if not data: raise OSError('Short installation readback')
        digest.update(data); offset += len(data); length -= len(data)
    return digest.hexdigest()


def pwrite_all(fd, data, offset):
    view = memoryview(data)
    while view:
        count = os.pwrite(fd, view, offset)
        if count <= 0: raise OSError('Short installation write')
        view = view[count:]; offset += count


def write_bundle(fd, directory, bundle, sparse=False):
    for part in bundle['plan']['partitions']:
        name = COMPONENTS[part['name']]; expected = bundle['artifacts'][name]
        digest = hashlib.sha256(); position = part['offset_bytes']; count = 0
        descriptor = os.open(directory/name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(descriptor, 'rb') as source:
            while data := source.read(CHUNK):
                digest.update(data); count += len(data)
                if count > expected['size_bytes']: raise ValueError('Artifact grew during installation: '+name)
                if not sparse or data.strip(b'\0'): pwrite_all(fd, data, position)
                position += len(data)
        if count != expected['size_bytes'] or digest.hexdigest() != expected['sha256']:
            raise ValueError('Artifact changed during installation: '+name)
        os.fsync(fd)
        if range_sha(fd, part['offset_bytes'], count) != expected['sha256']:
            raise ValueError('Component readback mismatch: '+name)
    for offset, data in gpt_records(bundle['plan']): pwrite_all(fd, data, offset)
    os.fsync(fd)
    for offset, expected in gpt_records(bundle['plan']):
        if os.pread(fd, len(expected), offset) != expected: raise ValueError('GPT readback mismatch')


def create_file(directory, destination, expected_manifest):
    directory, bundle = load_bundle(directory, expected_manifest)
    destination = Path(destination).absolute()
    if destination.resolve() != destination or destination.is_symlink(): raise ValueError('No symlinks in image destination')
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.ftruncate(fd, bundle['plan']['destination']['size'])
        write_bundle(fd, directory, bundle, sparse=True)
    finally: os.close(fd)
    return {'state': 'file-image-written-and-readback-verified', 'path': str(destination),
            'size_bytes': destination.stat().st_size, 'physical_installation': False}


def verify_file(directory, destination, expected_manifest):
    directory, bundle = load_bundle(directory, expected_manifest)
    destination = Path(destination)
    if destination.is_symlink() or not destination.is_file() or destination.stat().st_size != bundle['plan']['destination']['size']:
        raise ValueError('Expected canonical regular image with reviewed disk capacity')
    fd = os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for part in bundle['plan']['partitions']:
            info = bundle['artifacts'][COMPONENTS[part['name']]]
            if range_sha(fd, part['offset_bytes'], info['size_bytes']) != info['sha256']:
                raise ValueError('Disk component range integrity mismatch')
        for offset, data in gpt_records(bundle['plan']):
            if os.pread(fd, len(data), offset) != data: raise ValueError('Disk GPT integrity mismatch')
    finally: os.close(fd)
    return {'state': 'file-image-gpt-and-component-ranges-verified', 'unallocated_ranges': 'not included in receipt',
            'physical_installation': False}


def inspect_disk(observation, expected):
    matches = [disk for disk in observation['blockdevices'] if disk.get('type') == 'disk' and disk.get('serial') == expected['serial']]
    if len(matches) != 1: raise ValueError('Serial does not uniquely identify a physical disk')
    disk = matches[0]
    observed_model = (disk.get('model') or '').strip()
    expected_model = expected['model'].strip()
    if disk.get('size') != expected['size'] or not observed_model or observed_model not in (expected_model, expected_model[:16].strip()):
        raise ValueError('Destination capacity/model mismatch')
    pending = [disk]
    while pending:
        child = pending.pop()
        if any(mount for mount in child.get('mountpoints', []) if mount):
            raise ValueError('Destination or child volume is mounted/in use')
        if child.get('type') not in ('disk', 'part'):
            raise ValueError('Destination contains an active stacked device')
        pending.extend(child.get('children', []))
    return disk


def trusted_tool(name):
    for directory in ('/usr/sbin', '/sbin', '/usr/bin', '/bin'):
        candidate = Path(directory)/name
        if not candidate.exists() or not os.access(candidate, os.X_OK): continue
        real = candidate.resolve()
        if not real.is_file() or real.name == 'busybox': continue
        for entry in (real, *real.parents):
            info = entry.stat()
            if info.st_uid != 0 or info.st_mode & 0o022: raise ValueError('Unsafe root utility path')
        return str(real)
    raise ValueError('Offline environment is missing required utility: '+name)


def sysfs_serial(name):
    device = Path('/sys/class/block')/name/'device'
    vpd80 = device/'vpd_pg80'
    if vpd80.is_file():
        data = vpd80.read_bytes()
        if len(data) > 4:
            serial = data[4:].decode('ascii', 'ignore').strip('\x00 ')
            if serial: return serial
    direct = device/'serial'
    if direct.is_file():
        serial = direct.read_text(errors='ignore').strip()
        if serial: return serial
    return None


def preflight_disk(directory, expected_manifest):
    directory, bundle = load_bundle(directory, expected_manifest)
    expected = bundle['plan']['destination']
    # All prerequisites are checked before opening a device for writes.
    utilities = {name: trusted_tool(name) for name in ('lsblk', 'e2fsck', 'resize2fs', 'blkid')}
    result = subprocess.run([utilities['lsblk'], '-J', '-b', '-o', 'NAME,PATH,TYPE,SIZE,SERIAL,MODEL,MOUNTPOINTS'],
                            check=True, capture_output=True, text=True, timeout=15)
    observation = json.loads(result.stdout)
    for entry in observation.get('blockdevices', []):
        if entry.get('type') == 'disk' and not entry.get('serial') and entry.get('name'):
            entry['serial'] = sysfs_serial(entry['name'])
    disk = inspect_disk(observation, expected)
    return directory, bundle, utilities, disk


def install_disk(directory, expected_manifest, erase_serial):
    if os.geteuid() != 0: raise ValueError('Physical installation requires explicit offline local root')
    directory, bundle, utilities, disk = preflight_disk(directory, expected_manifest)
    expected = bundle['plan']['destination']
    if erase_serial != expected['serial']: raise ValueError('Explicit erase serial differs from reviewed destination')
    if 'installer_code' not in bundle: raise ValueError('Reviewed installer code receipt required for physical installation')
    path = Path(disk['path'])
    if path.resolve() != path or not stat.S_ISBLK(path.stat().st_mode): raise ValueError('Expected canonical block disk path')
    device_id = path.stat().st_rdev
    sysdir = Path('/sys/class/block')/path.name
    if (sysdir/'queue/logical_block_size').read_text().strip() != '512': raise ValueError('Only qualified 512-byte logical sector disks supported')
    for entry in [sysdir, *[p for p in sysdir.iterdir() if (p/'partition').is_file()]]:
        if list((entry/'holders').iterdir()): raise ValueError('Destination has active device holders')
    if (sysdir/'ro').read_text().strip() != '0': raise ValueError('Destination is read-only')
    # O_EXCL asks the kernel to reject an already claimed block device.
    fd = os.open(path, os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.fstat(fd).st_rdev != device_id: raise ValueError('Destination identity changed before opening')
        capacity = struct.unpack('Q', fcntl.ioctl(fd, 0x80081272, b'\0'*8))[0]  # BLKGETSIZE64
        if capacity != expected['size']: raise ValueError('Opened destination capacity mismatch')
        write_bundle(fd, directory, bundle)
        fcntl.ioctl(fd, 0x125f)  # BLKRRPART; busy devices fail visibly.
    finally: os.close(fd)
    for index, part in enumerate(bundle['plan']['partitions'], 1):
        if part['name'] not in ('data', 'development'): continue
        node = Path(str(path)+('p' if path.name[-1].isdigit() else '')+str(index))
        for _ in range(50):
            if node.exists(): break
            time.sleep(0.1)
        if not node.exists() or not stat.S_ISBLK(node.stat().st_mode): raise ValueError('Installed partition device did not appear')
        current_uuid = subprocess.check_output([utilities['blkid'], '-s', 'UUID', '-o', 'value', str(node)], text=True, timeout=15).strip()
        if current_uuid != part['fsuuid']: raise ValueError('Installed filesystem UUID mismatch before growth')
        checked = subprocess.run([utilities['e2fsck'], '-p', '-f', str(node)], timeout=300)
        if checked.returncode not in (0, 1): raise ValueError('Filesystem check failed; installation needs recovery')
        subprocess.run([utilities['resize2fs'], str(node)], check=True, timeout=300)
    os.sync()
    return {'state': 'physical-image-written-readback-verified-filesystems-grown', 'serial': erase_serial,
            'boot_acceptance': False, 'recovery': 'independent known-good USB required; no automatic rollback'}
