# SPDX-License-Identifier: GPL-3.0-only
"""Pinned offline A/B migration. Preserves original root filesystem and data/dev.

Default is read-only preflight. Applying to hardware requires its serial, exact
manifest SHA and an offline disk. Image mode accepts regular files only. This
operation is recoverable with the independent recovery medium, not power-loss
atomic: keep that medium and original ESP/GPT backups until physical acceptance.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

CHUNK = 1024*1024


def hash_range(fd, offset, length):
    value = hashlib.sha256()
    while length:
        block = os.pread(fd, min(CHUNK, length), offset)
        if not block: raise OSError('Short device read')
        value.update(block); offset += len(block); length -= len(block)
    return value.hexdigest()


def hash_file(path):
    with path.open('rb') as stream:
        value = hashlib.sha256()
        for block in iter(lambda: stream.read(CHUNK), b''): value.update(block)
    return value.hexdigest()


def pwrite_all(fd, block, position):
    view = memoryview(block)
    while view:
        count = os.pwrite(fd, view, position)
        if count <= 0: raise OSError('Short device write')
        position += count; view = view[count:]


def load(directory, pinned_sha):
    directory = Path(directory).resolve()
    manifest = directory/'migration.json'
    if manifest.is_symlink() or hash_file(manifest) != pinned_sha:
        raise ValueError('Externally pinned migration manifest mismatch')
    value = json.loads(manifest.read_text())
    if value['schema'] != 'comos.ab.migration.v1' or value['serial'] != 'WD-WCC4J0YLSAV2':
        raise ValueError('Unsupported migration/disk identity')
    expected = {'esp-before.vfat', 'esp-after.vfat', 'root-b.ext2', 'gpt-primary-before.bin',
                'gpt-backup-before.bin', 'gpt-primary-after.bin', 'gpt-backup-after.bin'}
    if set(value['artifacts']) != expected: raise ValueError('Unexpected migration artifact set')
    for name, info in value['artifacts'].items():
        path = directory/name
        if (path.is_symlink() or not path.is_file() or path.stat().st_size != info['bytes']
                or hash_file(path) != info['sha256']):
            raise ValueError('Migration artifact integrity failure: '+name)
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(directory/'migration.pub.pem'),
                    '-rawin', '-in', str(manifest), '-sigfile', str(directory/'migration.sig')],
                   check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    size = value['bytes']
    root = value['root']
    if (type(size) is not int or size <= 0 or root['a_offset'] <= 34*512
            or root['b_offset'] != root['a_offset']+root['slot_bytes']
            or root['b_offset']+root['slot_bytes'] > value['data_offset']
            or root['a_fs_bytes'] > root['slot_bytes']
            or value['artifacts']['root-b.ext2']['bytes'] > root['slot_bytes']
            or value['esp_offset']+value['artifacts']['esp-after.vfat']['bytes'] > root['a_offset']):
        raise ValueError('Unsafe migration geometry')
    return value


def physical_identity(path, expected):
    path = Path(path)
    if path.is_symlink() or not stat.S_ISBLK(path.stat().st_mode): raise ValueError('Whole block device required')
    base = Path('/sys/class/block')/path.name
    if (base/'partition').exists(): raise ValueError('Whole disk required')
    if int((base/'queue/logical_block_size').read_text()) != 512: raise ValueError('512-byte sectors required')
    device = base/'device'
    vpd = device/'vpd_pg80'
    serial = vpd.read_bytes()[4:].decode('ascii', 'ignore').strip('\x00 ') if vpd.exists() else (device/'serial').read_text().strip()
    if (serial != expected['serial'] or (device/'model').read_text().strip() != expected['model']
            or int((base/'size').read_text())*512 != expected['bytes']):
        raise ValueError('Disk serial/model/capacity changed')
    # Refuse every mounted child, swap, and stacked-device holder. No unmounts.
    devices = [base, *sorted(base.glob(path.name+'[0-9]*'))]
    numbers = {(p/'dev').read_text().strip() for p in devices}
    if any(list((p/'holders').iterdir()) for p in devices): raise ValueError('Disk has active holders')
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        if line.split()[2] in numbers: raise ValueError('Destination is mounted; boot independent recovery media')
    for line in Path('/proc/swaps').read_text().splitlines()[1:]:
        swap = Path(line.split()[0])
        if swap.exists():
            info = swap.stat()
            number = f'{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}'
            if number in numbers: raise ValueError('Destination has active swap')


def migrate(directory, pinned_sha, destination, *, apply=False, image=False, authorize_serial=None, rollback=False):
    directory = Path(directory).resolve()
    value = load(directory, pinned_sha)
    destination = Path(destination).absolute()
    if destination.is_symlink(): raise ValueError('No device/image symlinks')
    if image:
        if not stat.S_ISREG(destination.stat().st_mode) or destination.stat().st_size != value['bytes']:
            raise ValueError('Image mode requires a regular file with reviewed capacity')
    else:
        if os.geteuid() != 0: raise ValueError('Local root required')
        physical_identity(destination, value)
    if apply and authorize_serial != value['serial']:
        raise ValueError('Repeat the reviewed serial to authorize this migration')
    flags = os.O_RDWR if apply else os.O_RDONLY
    fd = os.open(destination, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        stage = 'after' if rollback else 'before'
        checks = [(f'gpt-primary-{stage}.bin', 0),
                  (f'gpt-backup-{stage}.bin', value['bytes']-33*512)]
        # GRUB consumes/confirms the trial by changing grubenv after deployment.
        # Rollback identifies the disk by GPT + original root A + physical serial;
        # it restores the pinned original ESP even after those expected edits.
        if not rollback: checks.append(('esp-before.vfat', value['esp_offset']))
        for name, offset in checks:
            info = value['artifacts'][name]
            if hash_range(fd, offset, info['bytes']) != info['sha256']:
                raise ValueError('Current disk differs from reviewed '+stage+' state: '+name)
        if hash_range(fd, value['root']['a_offset'], value['root']['a_fs_bytes']) != value['root']['a_sha256']:
            raise ValueError('Original root A filesystem changed')
        if apply:
            if not image: physical_identity(destination, value)
            operations = [] if rollback else [('root-b.ext2', value['root']['b_offset'])]
            end = 'before' if rollback else 'after'
            operations += [(f'esp-{end}.vfat', value['esp_offset']),
                           (f'gpt-backup-{end}.bin', value['bytes']-33*512),
                           (f'gpt-primary-{end}.bin', 0)]
            for name, offset in operations:
                position = offset
                with (directory/name).open('rb') as source:
                    for block in iter(lambda: source.read(CHUNK), b''):
                        pwrite_all(fd, block, position); position += len(block)
                os.fsync(fd)
                info = value['artifacts'][name]
                if hash_range(fd, offset, info['bytes']) != info['sha256']:
                    raise ValueError('Migration readback mismatch: '+name)
            if hash_range(fd, value['root']['a_offset'], value['root']['a_fs_bytes']) != value['root']['a_sha256']:
                raise ValueError('Original root A preservation check failed')
        return dict(schema='comos.ab.migration.result.v1', state='APPLIED' if apply else 'PREFLIGHT_PASS',
                    rollback=rollback, physical=not image, original_root_a_unchanged=True,
                    data_development_written=False, excluded_disk_opened=False)
    finally: os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, default=Path('/payload'))
    parser.add_argument('--manifest-sha256', required=True)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--disk', type=Path)
    target.add_argument('--image', type=Path)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--authorize-serial')
    parser.add_argument('--rollback', action='store_true')
    args = parser.parse_args()
    try:
        print(json.dumps(migrate(args.bundle, args.manifest_sha256, args.disk or args.image,
            apply=args.apply, image=args.image is not None, authorize_serial=args.authorize_serial,
            rollback=args.rollback), indent=2))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc: parser.exit(1, 'REFUSED: '+str(exc)+'\n')


if __name__ == '__main__': main()
