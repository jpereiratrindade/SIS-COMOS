#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare a bounded repository-only root candidate and one-shot RAM maintenance.

Private file artifacts only. Installed user databases, native development tools,
data/dev policy, kernel and normal boot entry are retained. A separate RAM kernel
has initramfs enabled and is used only for offline maintenance.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'foundation/python'))
import pkg_manager


def sha(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def read(image,path):
    return subprocess.run(['debugfs','-R','cat '+path,str(image)],capture_output=True,check=True).stdout


def prepare_boot(args,out):
    payload=out/'payload'
    artifacts=json.loads((payload/'manifest.json').read_text())['artifacts']
    # Extract the original boot entry without ever mounting the physical ESP.
    host=ROOT/'output/comos-s-physical-m1/host'
    subprocess.run([str(host/'bin/mcopy'),'-o','-i',str(args.esp_backup),'::/EFI/BOOT/grub.cfg',str(out/'original-grub.cfg')],check=True)
    subprocess.run([str(host/'bin/mcopy'),'-o','-i',str(args.esp_backup),'::/EFI/BOOT/bootx64.efi',str(out/'original-bootx64.efi')],check=True)
    shutil.copyfile(ROOT/'output/comos-s-physical-m1/images/efi-part/EFI/BOOT/bootx64.efi',out/'maintenance-bootx64.efi')
    primary=json.loads((ROOT/'build/comos-ab-migration-01/original-disk.json').read_text())
    import base64,struct,uuid
    table=base64.b64decode(primary['primary'])[1024:]
    entries=[]
    for index in range(4):
        record=table[index*128:(index+1)*128]
        entries.append({'uuid':str(uuid.UUID(bytes_le=record[16:32])),
                        'start':struct.unpack_from('<Q',record,32)[0],
                        'end':struct.unpack_from('<Q',record,40)[0]})
    original=(out/'original-grub.cfg').read_text()
    # Consume one maintenance trial before starting its kernel. Failure/panic
    # therefore returns to normal boot rather than looping maintenance forever.
    grub='''serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=5
set default=normal
set trial_slot=
load_env -f /EFI/COMOS/pkg-maintenance/grubenv
if [ "$trial_slot" = B ]; then
 set trial_slot=
 if save_env -f /EFI/COMOS/pkg-maintenance/grubenv trial_slot; then set default=maintenance; fi
fi
menuentry 'COMOS-PKG offline maintenance once' --id maintenance {
 linux /EFI/COMOS/pkg-maintenance/bzImage console=tty0 console=ttyS0,115200n8 panic=10
 initrd /EFI/COMOS/pkg-maintenance/initramfs.cpio.gz
}
'''
    # Keep exact original normal kernel arguments, including root authority.
    normal=original.split('menuentry ',1)[1].split('}',1)[0]
    body=normal.split('{',1)[1]
    grub+="menuentry 'SIS-COMOS normal boot' --id normal {"+body+'}\n'
    (out/'maintenance-grub.cfg').write_text(grub)
    context={'manifest_sha256':sha(payload/'manifest.json'),'serial':primary['serial'],
             'root_partuuid':entries[1]['uuid'],'data_partuuid':entries[2]['uuid'],'esp_partuuid':entries[0]['uuid'],
             'root_partition_bytes':(entries[1]['end']-entries[1]['start']+1)*512,
             'payload_relative':'state/pkg-repository-01',
             'maintenance_grub_sha256':sha(out/'maintenance-grub.cfg'),
             'maintenance_bootloader_sha256':sha(out/'maintenance-bootx64.efi')}
    (out/'context.json').write_text(json.dumps(context,indent=2)+'\n')
    from system_ab import encode_env
    (out/'grubenv').write_bytes(encode_env('A','B'))
    ram=out/'ram-root'
    shutil.copytree(ROOT/'output/comos-s-physical-m1/target',ram,symlinks=True)
    for name in ('source','esp','proc','sys','dev','run'):(ram/name).mkdir(exist_ok=True)
    shutil.copyfile(ROOT/'foundation/python/pkg_root_maintenance.py',ram/'maintenance.py')
    shutil.copyfile(out/'context.json',ram/'maintenance-context.json')
    shutil.copyfile(out/'original-grub.cfg',ram/'original-grub.cfg')
    shutil.copyfile(out/'original-bootx64.efi',ram/'original-bootx64.efi')
    shutil.copyfile(out/'signing/maintenance-system-01.pub.pem',ram/'maintenance.pub.pem')
    init=ram/'init'
    if init.is_symlink():init.unlink()
    init.write_text('#!/bin/sh\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\n'
                    'mount -t proc proc /proc\nmount -t sysfs sysfs /sys\n'
                    'mount -t devtmpfs devtmpfs /dev\nmount -t tmpfs tmpfs /run\n'
                    'exec python3 -B /maintenance.py\n')
    init.chmod(0o755)
    # fakeroot records root ownership, not workstation UID, in initramfs.
    with (out/'initramfs.cpio.gz').open('xb') as target:
        proc=subprocess.Popen([str(host/'bin/fakeroot'),'--','sh','-c',
            'set -eu; chown -hR 0:0 .; find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1'],
            cwd=ram,stdout=target,stderr=subprocess.PIPE)
        _,err=proc.communicate()
        if proc.returncode:raise RuntimeError(err.decode())
    kernel=args.maintenance_build/'linux/arch/x86/boot/bzImage'
    configuration=(args.maintenance_build/'linux/.config').read_text()
    if 'CONFIG_BLK_DEV_INITRD=y' not in configuration or 'CONFIG_RD_GZIP=y' not in configuration:raise ValueError('Maintenance kernel lacks initramfs')
    shutil.copyfile(kernel,out/'bzImage')
    receipt={**context,'original_esp_sha256':sha(args.esp_backup),
             'original_grub_sha256':sha(out/'original-grub.cfg'),
             'original_loader_sha256':sha(out/'original-bootx64.efi'),
             'root_before_sha256':artifacts['root-before.ext2.gz']['sha256'],
             'root_after_sha256':artifacts['root-after.ext2.gz']['sha256'],
             'initramfs_sha256':sha(out/'initramfs.cpio.gz'),'maintenance_kernel_sha256':sha(out/'bzImage'),
             'physical_applied':False,'acceptance':'PENDING_QEMU'}
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(receipt,indent=2))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--repack-ram',action='store_true',help='Preserve previous boot artifacts and repack RAM without changing root/payload')
    parser.add_argument('--maintenance-build',type=Path,default=ROOT/'build/comos-pkg-maintenance')
    parser.add_argument('--base-rootfs',type=Path,default=ROOT/'build/comos-5p-system/root-before.ext2')
    parser.add_argument('--esp-backup',type=Path,default=ROOT/'build/comos-ab-migration-01/esp-before.vfat')
    args=parser.parse_args()
    out=args.output.resolve()
    if args.repack_ram:
        previous=out/('previous-boot-'+str(len(list(out.glob('previous-boot-*')))+1))
        previous.mkdir()
        for name in ('context.json','initramfs.cpio.gz','receipt.json','ram-root'):
            if (out/name).exists():shutil.move(str(out/name),str(previous/name))
        prepare_boot(args,out)
        return
    if out.exists():parser.error('Preserve previous maintenance artifacts')
    out.mkdir(mode=0o700,parents=True)
    payload=out/'payload';payload.mkdir(mode=0o700)
    overlay=out/'overlay';overlay.mkdir()
    image=out/'root-after.ext2'
    subprocess.run(['cp','--reflink=auto','--sparse=always',str(args.base_rootfs),str(image)],check=True)
    image.chmod(0o600)
    files={}
    def add(source,dest,mode=0o644):
        target=overlay/dest;target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,target);target.chmod(mode)
        files[dest]={'sha256':sha(target),'mode':mode}
    for name in ('pkg_manager.py','elf_closure.py','pkg_repo.py','server_runtime.py'):
        add(ROOT/'foundation/python'/name,'usr/lib/comos/'+name)
    for name in ('comos-pkg','comos-pkg-repo'):
        add(ROOT/'foundation/tools'/name,'usr/bin/'+name,0o755)
    add(ROOT/'package/comos-pkg/S60comos-pkg-repo','etc/init.d/S60comos-pkg-repo',0o755)
    key=ROOT/'build/comos-repo-official-01/repo/trust/comos-official-exp01.pub.pem'
    add(key,'etc/comos/trust/packages/comos-official-exp01.pub.pem')
    policy=json.loads(read(args.base_rootfs,'/etc/comos/server.json'))
    policy['repository']={'enabled':True,'port':8080}
    path=out/'server.json';path.write_text(json.dumps(policy,indent=2)+'\n')
    add(path,'etc/comos/server.json')
    path=out/'repo-defaults'
    path.write_text('COMOS_PKG_REPO_ENABLED=yes\nCOMOS_PKG_REPO_LOG=/data/pkg-repo-runtime/service.log\n')
    add(path,'etc/default/comos-pkg-repo')
    commands=[];directories=set()
    for dest in files:
        for parent in Path(dest).parents:
            if str(parent)!='.':directories.add(str(parent))
    for parent in sorted(directories,key=lambda v:(v.count('/'),v)):commands.append('mkdir /'+parent)
    for dest,info in files.items():
        commands += ['rm /'+dest,f'write "{overlay/dest}" /{dest}',
                     f'set_inode_field /{dest} mode 010{info["mode"]:04o}',
                     f'set_inode_field /{dest} uid 0',f'set_inode_field /{dest} gid 0']
    subprocess.run(['debugfs','-w',str(image)],input='\n'.join(commands)+'\n',text=True,capture_output=True,check=True)
    for dest,info in files.items():
        if hashlib.sha256(read(image,'/'+dest)).hexdigest()!=info['sha256']:raise ValueError('Root candidate readback failed')
    for path in ('/etc/passwd','/etc/group','/etc/shadow','/etc/sudoers.d/comos-development','/etc/comos/profile.conf','/etc/comos/devarea.conf'):
        if read(image,path)!=read(args.base_rootfs,path):raise ValueError('Protected configuration changed: '+path)
    artifacts={}
    for name,source in [('root-before.ext2.gz',args.base_rootfs),('root-after.ext2.gz',image)]:
        with source.open('rb') as src,(payload/name).open('xb') as raw:
            with gzip.GzipFile(filename='',mode='wb',fileobj=raw,compresslevel=1,mtime=0) as dst:shutil.copyfileobj(src,dst)
        artifacts[name]={'sha256':sha(source),'bytes':source.stat().st_size,'compressed_sha256':sha(payload/name)}
    manifest={'schema':'comos.pkg.root.update.v1','artifacts':artifacts,'overlay':files,
              'users_changed':False,'partitions_changed':False}
    (payload/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    pkg_manager.keygen('maintenance-system-01',out/'signing')
    (out/'signing').chmod(0o700)
    subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(out/'signing/maintenance-system-01.key.pem'),
                    '-rawin','-in',str(payload/'manifest.json'),'-out',str(payload/'manifest.sig')],check=True)
    prepare_boot(args,out)



if __name__=='__main__':main()
