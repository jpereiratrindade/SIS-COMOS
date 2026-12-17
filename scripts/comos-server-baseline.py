#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only COMOS server inventory and GPT invariant. Never opens a disk for writing."""
import argparse
import json
from pathlib import Path
import subprocess

REMOTE = r'''
import hashlib, json, os, pathlib, struct
P = pathlib.Path
disks = {}
for name in ('sda', 'sdb'):
    base = P('/sys/class/block') / name
    size = int((base/'size').read_text()) * 512
    sector = int((base/'queue/logical_block_size').read_text())
    fd = os.open('/dev/'+name, os.O_RDONLY)
    try:
        header = os.pread(fd, sector, sector)
        if header[:8] != b'EFI PART': raise ValueError('Expected GPT: '+name)
        entries_lba, count, entry_size = struct.unpack_from('<QII', header, 72)
        length = count * entry_size
        if length > 1048576: raise ValueError('Oversize GPT array')
        backup_lba = struct.unpack_from('<Q', header, 32)[0]
        backup = os.pread(fd, sector, backup_lba * sector)
        backup_entries_lba = struct.unpack_from('<Q', backup, 72)[0]
        primary = os.pread(fd, sector * 2, 0) + os.pread(fd, length, entries_lba * sector)
        secondary = backup + os.pread(fd, length, backup_entries_lba * sector)
        disks[name] = dict(bytes=size, sector_bytes=sector,
            gpt_sha256=hashlib.sha256(primary + secondary).hexdigest(),
            partitions={p.name:dict(start=int((p/'start').read_text()), sectors=int((p/'size').read_text()))
                        for p in sorted(base.glob(name+'[0-9]*'))})
    finally: os.close(fd)
print(json.dumps(dict(schema='comos.server.baseline.v1', disks=disks,
    os_release=P('/etc/os-release').read_text(), cmdline=P('/proc/cmdline').read_text().strip(),
    mounts=P('/proc/mounts').read_text().splitlines(), boot_id=P('/proc/sys/kernel/random/boot_id').read_text().strip()), indent=2))
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', default='operator@10.163.80.169')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compare', type=Path)
    args = parser.parse_args()
    if args.output.exists(): parser.error('Preserve existing evidence')
    result = subprocess.run(['ssh', '-oBatchMode=yes', '-oConnectTimeout=10', args.target,
                             'sudo -n python3 -B -'], input=REMOTE, text=True, capture_output=True, check=True)
    value = json.loads(result.stdout)
    if args.compare:
        before = json.loads(args.compare.read_text())
        if value['disks']['sda'] != before['disks']['sda']:
            raise RuntimeError('Excluded sda GPT/geometry invariant failed')
        value['sda_invariant'] = 'PASS'
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(value, indent=2)+'\n')
    print('Baseline saved; sda GPT/geometry '+('unchanged' if args.compare else 'recorded')+'. No disk writes.')


if __name__ == '__main__': main()
