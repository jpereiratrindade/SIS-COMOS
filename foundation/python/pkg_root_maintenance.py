# SPDX-License-Identifier: GPL-3.0-only
"""RAM-only offline root update for the bounded COMOS-PKG service integration.

No partition edits. A pinned manifest, Ed25519 signature, original root hash and
disk serial must match before any root write. GRUB consumes the maintenance boot
once; the normal entry remains available. A verified compressed original root
is retained on persistent data and independently on the workstation.
"""
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

CHUNK = 1024*1024


def sha_file(path):
    with path.open('rb') as stream:
        value=hashlib.sha256()
        for block in iter(lambda:stream.read(CHUNK), b''): value.update(block)
    return value.hexdigest()


def device(identifier):
    deadline=time.monotonic()+30
    while True:
        found=[]
        for path in Path('/sys/class/block').iterdir():
            values=dict(line.split('=',1) for line in (path/'uevent').read_text().splitlines() if '=' in line)
            if values.get('PARTUUID')==identifier:found.append(path)
        if len(found)==1:return found[0]
        if found or time.monotonic()>=deadline:raise ValueError('Partition identity is not unique/available')
        time.sleep(0.1)


def serial(disk):
    vpd=disk/'device/vpd_pg80'
    if vpd.exists():return vpd.read_bytes()[4:].decode('ascii','ignore').strip('\x00 ')
    for path in (disk/'device/serial',disk/'serial'):
        if path.exists():return path.read_text().strip()
    raise ValueError('No stable disk serial')


def root_hash(fd, length):
    value=hashlib.sha256();offset=0
    while offset<length:
        block=os.pread(fd,min(CHUNK,length-offset),offset)
        if not block:raise OSError('Short root read')
        value.update(block);offset+=len(block)
    return value.hexdigest()


def inflate_hash(path):
    value=hashlib.sha256();length=0
    with gzip.open(path,'rb') as stream:
        for block in iter(lambda:stream.read(CHUNK),b''):value.update(block);length+=len(block)
    return value.hexdigest(),length


def write_root(fd, source, expected, length):
    offset=0;value=hashlib.sha256()
    with gzip.open(source,'rb') as stream:
        for block in iter(lambda:stream.read(CHUNK),b''):
            if offset+len(block)>length:raise ValueError('Root artifact grew')
            value.update(block);view=memoryview(block)
            while view:
                count=os.pwrite(fd,view,offset)
                if count<=0:raise OSError('Short root write')
                view=view[count:];offset+=count
    os.fsync(fd)
    if offset!=length or value.hexdigest()!=expected or root_hash(fd,length)!=expected:
        raise ValueError('Root write/readback integrity failure')


def main():
    config=json.loads(Path('/maintenance-context.json').read_text())
    if os.geteuid()!=0 or not Path('/init').is_file():raise ValueError('Independent RAM recovery required')
    # initramfs has no mounted production root. Reject accidental invocation from
    # a normal installed system even if its /init happens to exist.
    mounts=[line.split() for line in Path('/proc/mounts').read_text().splitlines()]
    if any(line[1]=='/' and line[2] not in ('rootfs','ramfs','tmpfs') for line in mounts):
        raise ValueError('Root update is offline-only')
    root=device(config['root_partuuid']);data=device(config['data_partuuid']);esp=device(config['esp_partuuid'])
    disk=root.resolve().parent
    if any(p.resolve().parent!=disk for p in (data,esp)) or serial(disk)!=config['serial']:
        raise ValueError('Maintenance disk identity mismatch')
    for part in (root,data,esp):
        number=(part/'dev').read_text().strip()
        if any(line.split()[2]==number for line in Path('/proc/self/mountinfo').read_text().splitlines()):
            raise ValueError('Destination filesystem already mounted')
    if int((root/'size').read_text())*512!=config['root_partition_bytes']:
        raise ValueError('Root partition capacity changed')
    subprocess.run(['mount','-t','vfat','-o','rw,nosuid,nodev,noexec','/dev/'+esp.name,'/esp'],check=True)
    try:
        # Return firmware to its exact original config before touching the root.
        original=Path('/original-grub.cfg').read_bytes()
        target=Path('/esp/EFI/BOOT/grub.cfg')
        if sha_file(target)!=config['maintenance_grub_sha256']:
            raise ValueError('Boot configuration differs from reviewed maintenance entry')
        with target.open('wb') as out:out.write(original);out.flush();os.fsync(out.fileno())
        if sha_file(target)!=hashlib.sha256(original).hexdigest():raise ValueError('Boot restore failed')
        loader=Path('/esp/EFI/BOOT/bootx64.efi')
        if sha_file(loader)!=config['maintenance_bootloader_sha256']:
            raise ValueError('Maintenance loader differs from reviewed artifact')
        original_loader=Path('/original-bootx64.efi').read_bytes()
        with loader.open('wb') as out:out.write(original_loader);out.flush();os.fsync(out.fileno())
        if sha_file(loader)!=hashlib.sha256(original_loader).hexdigest():raise ValueError('Original loader restore failed')
    finally:subprocess.run(['umount','/esp'],check=True)
    subprocess.run(['mount','-t','ext4','-o','ro,noload,nosuid,nodev,noexec','/dev/'+data.name,'/source'],check=True)
    bundle=Path('/source')/config['payload_relative']
    manifest=bundle/'manifest.json'
    if sha_file(manifest)!=config['manifest_sha256']:raise ValueError('Pinned maintenance manifest mismatch')
    subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey','/maintenance.pub.pem','-rawin',
                    '-in',str(manifest),'-sigfile',str(bundle/'manifest.sig')],check=True)
    value=json.loads(manifest.read_text())
    if value['schema']!='comos.pkg.root.update.v1':raise ValueError('Unsupported root update')
    for name in ('root-before.ext2.gz','root-after.ext2.gz'):
        info=value['artifacts'][name]
        path=bundle/name
        if path.is_symlink() or sha_file(path)!=info['compressed_sha256']:
            raise ValueError('Compressed root integrity failure')
        if inflate_hash(path)!=(info['sha256'],info['bytes']):raise ValueError('Root artifact integrity failure')
        if info['bytes']>config['root_partition_bytes']:raise ValueError('Root artifact exceeds partition')
    before=value['artifacts']['root-before.ext2.gz'];after=value['artifacts']['root-after.ext2.gz']
    if before['bytes']!=after['bytes']:raise ValueError('Bounded update cannot resize a filesystem')
    fd=os.open('/dev/'+root.name,os.O_RDWR|os.O_EXCL|os.O_CLOEXEC)
    result={'schema':'comos.pkg.root.update.result.v1','state':'PREFLIGHT','root_partuuid':config['root_partuuid'],
            'serial':config['serial'],'partition_table_written':False,'other_disks_opened':False}
    try:
        if root_hash(fd,before['bytes'])!=before['sha256']:raise ValueError('Installed root changed since backup')
        print('COMOS_PKG_ROOT_UPDATE_BEGIN',flush=True)
        try:
            write_root(fd,bundle/'root-after.ext2.gz',after['sha256'],after['bytes'])
            result.update(state='UPDATED',root_sha256=after['sha256'])
        except BaseException:
            write_root(fd,bundle/'root-before.ext2.gz',before['sha256'],before['bytes'])
            result.update(state='ROLLED_BACK',root_sha256=before['sha256'])
            raise
    finally:
        os.close(fd)
        subprocess.run(['mount','-o','remount,rw','/source'],check=True)
        target=bundle/'result.json'
        with target.open('w') as out:json.dump(result,out,indent=2);out.write('\n');out.flush();os.fsync(out.fileno())
        os.sync()
        subprocess.run(['umount','/source'],check=True)
    print('COMOS_PKG_ROOT_UPDATE_'+result['state'],flush=True)


if __name__=='__main__':
    try:main()
    except BaseException as exc:
        print('COMOS_PKG_ROOT_UPDATE_FAILED: '+str(exc),flush=True)
        time.sleep(5)
    os.sync()
    subprocess.run(['/sbin/reboot','-f'])
    while True:time.sleep(1)
