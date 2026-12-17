#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Rehearse offline USB boot and destination preflight using regular files only.

The second disk is a NEW empty qcow2 file with the reviewed test model/serial.
No physical disk is passed to QEMU. Guest startup only prepares RAM/preflight;
it never starts the physical installation command automatically.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'foundation/python'))
from installation import sha, range_sha


def start(media,directory):
    spec=importlib.util.spec_from_file_location('offline_media',ROOT/'scripts/comos-s-offline-media.py')
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    media=media.absolute(); directory=directory.absolute()
    if media.resolve()!=media or directory.resolve()!=directory or directory.exists() or directory.is_symlink():
        raise ValueError('Canonical media and new private VM directory required')
    receipt=json.loads((media/'receipt.json').read_text())
    if receipt['schema']!='comos.offline.media.v1' or receipt['physical_writes'] is not False: raise ValueError('File-only media receipt required')
    image=media/'comos-s-offline.img'
    if image.is_symlink() or not image.is_file() or image.stat().st_size!=receipt['size_bytes']: raise ValueError('Media file capacity mismatch')
    fd=os.open(image,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        for part in receipt['partitions']:
            source=media/part['component']
            if source.is_symlink() or sha(source)!=part['sha256']: raise ValueError('Media component integrity mismatch')
            if range_sha(fd,part['offset_bytes'],part['size_bytes'])!=part['sha256']: raise ValueError('Media component range mismatch')
        for position,data in module.gpt(receipt['size_bytes'],receipt['partitions']):
            if os.pread(fd,len(data),position)!=data: raise ValueError('Media GPT mismatch')
    finally: os.close(fd)
    manifest=ROOT/'output/comos-s-development-exp02/images/installation-manifest.json'
    if sha(manifest)!=receipt['installation_manifest_sha256']: raise ValueError('Different reviewed installation candidate')
    destination=json.loads(manifest.read_text())['plan']['destination']
    if any(',' in destination[key] or '\n' in destination[key] for key in ('model','serial')): raise ValueError('Unsupported simulated identity characters')
    directory.mkdir(mode=0o700,parents=True)
    firmware=Path('/usr/share/edk2/ovmf')
    shutil.copyfile(firmware/'OVMF_VARS.fd',directory/'vars.fd')
    subprocess.run(['qemu-img','create','-q','-f','qcow2','-F','raw','-b',str(image),str(directory/'media.qcow2')],check=True)
    subprocess.run(['qemu-img','create','-q','-f','qcow2',str(directory/'destination.qcow2'),str(destination['size'])],check=True)
    argv=['qemu-system-x86_64','-name','comos-offline-private-rehearsal','-machine','q35','-accel','kvm','-cpu','host','-m','8192','-smp','2',
        '-drive','if=pflash,format=raw,readonly=on,file='+str(firmware/'OVMF_CODE.fd'),
        '-drive','if=pflash,format=raw,file='+str(directory/'vars.fd'),
        '-drive','if=virtio,format=qcow2,file='+str(directory/'media.qcow2'),
        '-drive','if=none,id=destination,format=qcow2,file='+str(directory/'destination.qcow2'),
        '-device','ide-hd,drive=destination,bus=ide.0,model='+destination['model']+',serial='+destination['serial'],
        '-nic','none','-display','none','-vga','none','-monitor','none',
        '-serial','file:'+str(directory/'serial.log'),'-qmp','unix:'+str(directory/'qmp.sock')+',server=on,wait=off',
        '-pidfile',str(directory/'pid'),'-daemonize']
    with (directory/'start.log').open('x') as log: subprocess.run(argv,check=True,stdout=log,stderr=subprocess.STDOUT)
    record=dict(schema='comos.offline.vm.v1',state='STARTED_UNACCEPTED',argv=argv,
                installation_manifest_sha256=receipt['installation_manifest_sha256'],
                physical_devices=False,automatic_installation=False)
    (directory/'launch.json').write_text(json.dumps(record,indent=2)+'\n')
    print(json.dumps(record))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--media',type=Path,required=True)
    parser.add_argument('--directory',type=Path,required=True)
    args=parser.parse_args()
    try: start(args.media,args.directory)
    except (OSError,ValueError,KeyError,subprocess.SubprocessError) as exc: parser.exit(1,'OFFLINE VM REFUSED/FAILED: '+str(exc)+'\n')


if __name__=='__main__': main()
