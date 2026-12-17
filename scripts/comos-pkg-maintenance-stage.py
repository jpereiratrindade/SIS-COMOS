#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Stage and optionally arm the exact QEMU-qualified one-shot maintenance boot.

Root stays read-only. Only the identified, unmounted ESP receives boot files.
Its original loader/config and complete backup are retained independently. This
script never writes a partition table or opens an excluded disk.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


def sha(path):
    with path.open('rb') as stream:
        value=hashlib.sha256()
        for block in iter(lambda:stream.read(1024*1024),b''):value.update(block)
    return value.hexdigest()


def part(identifier):
    found=[]
    for path in Path('/sys/class/block').iterdir():
        values=dict(line.split('=',1) for line in (path/'uevent').read_text().splitlines() if '=' in line)
        if values.get('PARTUUID')==identifier:found.append(path)
    if len(found)!=1:raise ValueError('Partition UUID is not unique')
    return found[0]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--upload',type=Path,required=True)
    parser.add_argument('--receipt-sha256',required=True)
    parser.add_argument('--mtools-sha256',required=True)
    parser.add_argument('--arm-boot-once',action='store_true')
    args=parser.parse_args()
    if os.geteuid()!=0:parser.error('Root required')
    mounts=[line.split() for line in Path('/proc/mounts').read_text().splitlines()]
    if 'ro' not in next(line for line in mounts if line[1]=='/')[3].split(','):
        raise ValueError('Installed root must remain read-only')
    upload=args.upload
    destination=Path('/data/state/pkg-repository-01')
    resume=upload==destination
    if resume and json.loads((destination/'stage.json').read_text())['state']!='PREPARED':
        raise ValueError('Only an unarmed prepared stage may resume')
    if upload.is_symlink() or (not resume and upload.parent!=Path('/data/operator')):
        raise ValueError('Explicit private operator upload directory required')
    receipt=upload/'boot/receipt.json'
    if sha(receipt)!=args.receipt_sha256:raise ValueError('Pinned receipt mismatch')
    value=json.loads(receipt.read_text())
    root=part(value['root_partuuid']);esp=part(value['esp_partuuid']);data=part(value['data_partuuid'])
    disk=root.resolve().parent
    vpd=disk/'device/vpd_pg80'
    if (not vpd.exists() or vpd.read_bytes()[4:].decode('ascii','ignore').strip('\x00 ')!=value['serial']
            or any(p.resolve().parent!=disk for p in (esp,data))):raise ValueError('Stable target disk identity changed')
    if int((root/'size').read_text())*512!=value['root_partition_bytes']:raise ValueError('Root geometry changed')
    number=(esp/'dev').read_text().strip()
    if any(line.split()[2]==number for line in Path('/proc/self/mountinfo').read_text().splitlines()):
        raise ValueError('ESP must be unmounted for userspace FAT staging')
    if sha(upload/'manifest.json')!=value['manifest_sha256']:raise ValueError('Manifest mismatch')
    manifest=json.loads((upload/'manifest.json').read_text())
    for name,info in manifest['artifacts'].items():
        if name not in ('root-before.ext2.gz','root-after.ext2.gz') or sha(upload/name)!=info['compressed_sha256']:
            raise ValueError('Root payload mismatch')
    for name,key in [('initramfs.cpio.gz','initramfs_sha256'),('bzImage','maintenance_kernel_sha256'),
                     ('maintenance-bootx64.efi','maintenance_bootloader_sha256'),
                     ('maintenance-grub.cfg','maintenance_grub_sha256'),
                     ('original-grub.cfg','original_grub_sha256'),('original-bootx64.efi','original_loader_sha256')]:
        if sha(upload/'boot'/name)!=value[key]:raise ValueError('Boot artifact mismatch: '+name)
    if sha(upload/'mtools')!=args.mtools_sha256:raise ValueError('Native mtools integrity mismatch')
    # Confirm the exact immutable source prefix and original full ESP, not just
    # their filenames or current mount flags, before preparing any boot writes.
    fd=os.open('/dev/'+root.name,os.O_RDONLY)
    try:
        digest=hashlib.sha256();offset=0;length=manifest['artifacts']['root-before.ext2.gz']['bytes']
        while offset<length:
            block=os.pread(fd,min(1024*1024,length-offset),offset)
            if not block:raise OSError('Short installed-root read')
            digest.update(block);offset+=len(block)
        if digest.hexdigest()!=value['root_before_sha256']:raise ValueError('Installed root changed')
    finally:os.close(fd)
    if sha(Path('/dev')/esp.name)!=value['original_esp_sha256']:raise ValueError('ESP changed since independent backup')
    if not resume:
        if destination.exists() or destination.is_symlink():raise ValueError('Preserve existing maintenance state')
        os.rename(upload,destination)
    for path in (destination,*destination.rglob('*')):
        if path.is_symlink():raise ValueError('Unexpected staged symlink')
        os.chown(path,0,0)
        path.chmod(0o700 if path.is_dir() else 0o600)
    tools=Path('/opt/comos-dev/maintenance-tools')
    tools.mkdir(mode=0o755,exist_ok=True)
    if tools.is_symlink() or tools.stat().st_uid!=0 or tools.stat().st_mode & 0o022:raise ValueError('Unsafe maintenance tools path')
    tools=tools/'pkg-repository-01';tools.mkdir(mode=0o755,exist_ok=resume)
    if tools.is_symlink() or tools.stat().st_uid!=0 or tools.stat().st_mode & 0o022:
        raise ValueError('Unsafe native tools directory')
    for name in ('mcopy','mmd'):
        shutil.copyfile(destination/'mtools',tools/name);(tools/name).chmod(0o755)
    subprocess.run([str(tools/'mcopy'),'-V'],check=True)
    state={'schema':'comos.pkg.maintenance.stage.v1','state':'PREPARED','root_unchanged':True,
           'partition_table_written':False,'receipt_sha256':args.receipt_sha256,
           'boot_id_before':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}
    (destination/'stage.json').write_text(json.dumps(state,indent=2)+'\n')
    if args.arm_boot_once:
        esp_device='/dev/'+esp.name
        readback=destination/'readback';readback.mkdir(mode=0o700,exist_ok=resume)
        def copy(source,target):subprocess.run([str(tools/'mcopy'),'-o','-i',esp_device,str(source),target],check=True)
        def verify(remote,expected):
            copy(remote,str(readback/'file'))
            if sha(readback/'file')!=expected:raise ValueError('ESP readback mismatch: '+remote)
        verify('::/EFI/BOOT/grub.cfg',value['original_grub_sha256'])
        verify('::/EFI/BOOT/bootx64.efi',value['original_loader_sha256'])
        for name in ('::/EFI/COMOS','::/EFI/COMOS/pkg-maintenance'):
            subprocess.run([str(tools/'mmd'),'-i',esp_device,name],check=True)
        try:
            for name,key in [('bzImage','maintenance_kernel_sha256'),('initramfs.cpio.gz','initramfs_sha256')]:
                target='::/EFI/COMOS/pkg-maintenance/'+name
                copy(destination/'boot'/name,target);verify(target,value[key])
            target='::/EFI/COMOS/pkg-maintenance/grubenv'
            copy(destination/'boot/grubenv',target);verify(target,sha(destination/'boot/grubenv'))
            copy(destination/'boot/maintenance-bootx64.efi','::/EFI/BOOT/bootx64.efi')
            verify('::/EFI/BOOT/bootx64.efi',value['maintenance_bootloader_sha256'])
            # Config is published last, after kernel, initrd, one-shot state and loader.
            copy(destination/'boot/maintenance-grub.cfg','::/EFI/BOOT/grub.cfg')
            verify('::/EFI/BOOT/grub.cfg',value['maintenance_grub_sha256'])
        except BaseException:
            copy(destination/'boot/original-bootx64.efi','::/EFI/BOOT/bootx64.efi')
            copy(destination/'boot/original-grub.cfg','::/EFI/BOOT/grub.cfg')
            raise
        state['state']='BOOT_ARMED_ONCE'
        (destination/'stage.json').write_text(json.dumps(state,indent=2)+'\n')
    os.sync()
    print(json.dumps(state,indent=2))


if __name__=='__main__':main()
