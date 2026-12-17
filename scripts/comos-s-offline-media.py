#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose a NEW regular offline USB image. No device writes or host mounts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import uuid
import zlib
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
from part_contracts import Engine, digest
from installation import load_bundle, sha, pwrite_all, range_sha, COMPONENTS, TYPES
from elf_closure import resolve, verify
MIB = 1024**2


def gpt(size, parts):
    sectors = size//512
    table = bytearray(128*128)
    for index, part in enumerate(parts):
        first, length = part['offset_bytes']//512, part['size_bytes']//512
        table[index*128:(index+1)*128] = struct.pack('<16s16sQQQ72s',
            uuid.UUID(TYPES[part['role']]).bytes_le, uuid.UUID(part['partuuid']).bytes_le,
            first, first+length-1, 0, part['role'].encode('utf-16-le').ljust(72,b'\0'))
    layout = [{key: part[key] for key in ('role','offset_bytes','size_bytes','partuuid','fsuuid')} for part in parts]
    identifier = uuid.uuid5(uuid.NAMESPACE_OID, json.dumps(layout,sort_keys=True)).bytes_le
    def header(current, backup, entries):
        data = bytearray(struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART',0x10000,92,0,0,
            current,backup,34,sectors-34,identifier,entries,128,128,zlib.crc32(table)))
        struct.pack_into('<I',data,16,zlib.crc32(data)); return bytes(data).ljust(512,b'\0')
    mbr = bytearray(512)
    mbr[446:462] = struct.pack('<B3sB3sII',0,b'\0\2\0',0xee,b'\xff'*3,1,min(sectors-1,0xffffffff))
    mbr[510:512] = b'\x55\xaa'
    return [(size-33*512,bytes(table)),(size-512,header(sectors-1,1,sectors-33)),
            (1024,bytes(table)),(512,header(1,sectors-1,2)),(0,bytes(mbr))]


def create(directory, size):
    if os.geteuid() == 0: raise ValueError('Compose as a normal user; no physical authority required')
    directory = directory.absolute()
    if directory.resolve() != directory or directory.exists() or directory.is_symlink(): raise ValueError('New canonical private output required')
    if size % 512 or size < 4*1024**3: raise ValueError('At least 4 GiB, aligned to sectors, required')
    system = Engine(ROOT, ROOT/'contracts/server-development-parts.json')
    tools = Engine(ROOT, ROOT/'contracts/server-installer-tools-parts.json')
    if not system.plan()['parts']['image']['reusable'] or not tools.plan()['parts']['utilities']['reusable']:
        raise ValueError('Admitted system image and utility provider required')
    binaries, host = system.out/'images', system.out/'host'
    pinned = sha(binaries/'installation-manifest.json')
    _, bundle = load_bundle(binaries,pinned)
    directory.mkdir(mode=0o700,parents=True)
    names = ['installation-manifest.json','installer','bzImage',*COMPONENTS.values()]
    tree = directory/'bundle-tree'; tree.mkdir()
    archive = tree/'bundle.tar.gz'
    subprocess.run(['tar','--sort=name','--owner=0','--group=0','--numeric-owner','-I','gzip -1','-cf',str(archive),'-C',str(binaries),*names],check=True)
    if archive.stat().st_size > 850*MIB: raise ValueError('Compressed bundle exceeds media partition allowance')
    parts=[]; offset=MIB
    for role,length in [('esp',64*MIB),('system',1536*MIB),('data',1024*MIB)]:
        parts.append(dict(role=role,offset_bytes=offset,size_bytes=length,partuuid=str(uuid.uuid4()),fsuuid=str(uuid.uuid4())))
        offset+=length
    if offset > size-33*512: raise ValueError('Media layout exceeds file capacity')
    config = dict(schema='comos.offline.media.context.v1',manifest_sha256=pinned,
                  archive_sha256=sha(archive),bundle_fsuuid=parts[2]['fsuuid'],
                  unpacked_bytes=sum(v['size_bytes'] for v in bundle['artifacts'].values())+16*MIB)
    (directory/'offline-installation.json').write_text(json.dumps(config,indent=2)+'\n')
    rootfs=directory/'rootfs.ext2'
    subprocess.run(['cp','--reflink=auto','--sparse=always',str(binaries/'rootfs.ext2'),str(rootfs)],check=True)
    # Patch only this private filesystem image; preserve the admitted system.
    entries=['/bin/lsblk','/sbin/blkid','/sbin/e2fsck','/sbin/resize2fs']
    closure=verify(tools.out/'target',entries)
    files={name:resolve(tools.out/'target',name) for name in closure if not (name.startswith('/lib') and ('/libc.so.' in name or 'ld-linux-' in name))}
    files['/usr/sbin/comos-offline-install']=ROOT/'foundation/tools/comos-offline-install'
    files['/etc/comos/offline-installation.json']=directory/'offline-installation.json'
    startup=directory/'S98comos-offline'
    startup.write_text('#!/bin/sh\ncase "$1" in start) /usr/sbin/comos-offline-install --prepare ;; stop) : ;; *) exit 2 ;; esac\n')
    files['/etc/init.d/S98comos-offline']=startup
    passwd=directory/'passwd'
    subprocess.run([str(host/'sbin/debugfs'),'-R','dump /etc/passwd '+str(passwd),str(rootfs)],check=True,capture_output=True)
    lines=[]
    for line in passwd.read_text().splitlines():
        fields=line.split(':')
        if fields[0]=='operator': fields[5]='/home/operator'
        lines.append(':'.join(fields))
    passwd.write_text('\n'.join(lines)+'\n'); files['/etc/passwd']=passwd
    commands=['mkdir /mnt/comos-install-bundle','rm /usr/bin/lsblk']
    modes={}
    for target,source in files.items():
        mode=0o755 if target in entries or target.endswith(('comos-offline-install','S98comos-offline')) else (source.stat().st_mode & 0o777)
        modes[target]=mode
        commands += ['rm '+target,'write '+json.dumps(str(source))+' '+target,
                     'set_inode_field '+target+' uid 0','set_inode_field '+target+' gid 0',
                     'set_inode_field '+target+' mode '+('0'+format(0o100000|mode,'o'))]
    batch=directory/'debugfs-commands'; batch.write_text('\n'.join(commands)+'\n')
    with (directory/'debugfs.log').open('x') as log:
        subprocess.run([str(host/'sbin/debugfs'),'-w','-f',str(batch),str(rootfs)],check=True,stdout=log,stderr=subprocess.STDOUT)
    check=directory/'readback'
    for target,source in files.items():
        if check.exists(): check.unlink()
        subprocess.run([str(host/'sbin/debugfs'),'-R','dump '+target+' '+str(check),str(rootfs)],check=True,capture_output=True)
        if not check.is_file() or sha(check)!=sha(source): raise ValueError('Offline root patch readback mismatch: '+target)
    check.unlink()
    subprocess.run([str(host/'sbin/tune2fs'),'-U',parts[1]['fsuuid'],str(rootfs)],check=True)
    payload=directory/'bundle.ext4'
    with payload.open('xb') as stream: stream.truncate(parts[2]['size_bytes'])
    subprocess.run([str(host/'sbin/mkfs.ext4'),'-q','-F','-m','0','-E','root_owner=0:0','-U',parts[2]['fsuuid'],'-L','COMOS_INSTALL','-d',str(tree),str(payload)],check=True)
    efi=directory/'efi/EFI/BOOT'; efi.mkdir(parents=True)
    shutil.copyfile(binaries/'efi-part/EFI/BOOT/bootx64.efi',efi/'bootx64.efi')
    (efi/'grub.cfg').write_text('serial --unit=0 --speed=115200\nterminal_input console serial\nterminal_output console serial\nset timeout=3\nset default=0\n'
        "menuentry 'COMOS-S EXP02 OFFLINE INSTALLER - no automatic disk writes' {\n linux /bzImage root=PARTUUID="+parts[1]['partuuid']+' rootwait ro rootflags=noload comos.mode=recovery net.ifnames=0 biosdevname=0 console=tty0 console=ttyS0,115200n8\n}\n')
    esp=directory/'esp.vfat'
    with esp.open('xb') as stream: stream.truncate(parts[0]['size_bytes'])
    subprocess.run([str(host/'sbin/mkfs.vfat'),'-F','32','-n','COMOS_SETUP',str(esp)],check=True)
    subprocess.run([str(host/'bin/mcopy'),'-i',str(esp),'-s',str(directory/'efi/EFI'),'::/'],check=True)
    subprocess.run([str(host/'bin/mcopy'),'-i',str(esp),str(binaries/'bzImage'),'::/bzImage'],check=True)
    image=directory/'comos-s-offline.img'
    fd=os.open(image,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    records=[]
    try:
        os.ftruncate(fd,size)
        for part,source in zip(parts,(esp,rootfs,payload)):
            position=part['offset_bytes']
            with source.open('rb') as stream:
                while data:=stream.read(MIB):
                    if data.strip(b'\0'): pwrite_all(fd,data,position)
                    position+=len(data)
            if range_sha(fd,part['offset_bytes'],source.stat().st_size)!=sha(source): raise ValueError('Media component readback mismatch')
            records.append(dict(part,component=source.name,sha256=sha(source)))
        for position,data in gpt(size,parts): pwrite_all(fd,data,position)
        os.fsync(fd)
        for position,data in gpt(size,parts):
            if os.pread(fd,len(data),position)!=data: raise ValueError('Media GPT readback mismatch')
    finally: os.close(fd)
    receipt=dict(schema='comos.offline.media.v1',state='FILE_CREATED_UNACCEPTED',size_bytes=size,
        image=str(image),partitions=records,installation_manifest_sha256=pinned,
        config=config,utility_receipt_digest=digest(tools.load('.comos-part-utilities.json')),
        physical_writes=False,virtual_acceptance=False,unallocated_ranges='not included in component receipt')
    (directory/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(receipt))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory',type=Path,required=True)
    parser.add_argument('--media-size-bytes',type=int,required=True)
    args=parser.parse_args()
    try: create(args.directory,args.media_size_bytes)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc: parser.exit(1,'MEDIA COMPOSITION FAILED: '+str(exc)+'\n')


if __name__=='__main__': main()
