#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run an admitted physical-profile candidate under UEFI, offline and headless.

No direct-kernel shortcut, institutional NIC, persistent disk or original image writes.
Missing candidate is a refusal, never a PASS. Retain the serial log as evidence.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'foundation/python'))
from part_contracts import Engine


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec',type=Path,default=ROOT/'contracts/server-physical-parts.json')
    parser.add_argument('--firmware',type=Path,default=Path('/usr/share/edk2/ovmf/OVMF_CODE.fd'))
    parser.add_argument('--vars',type=Path,default=Path('/usr/share/edk2/ovmf/OVMF_VARS.fd'))
    parser.add_argument('--seconds',type=int,default=90)
    args=parser.parse_args()
    if not 10<=args.seconds<=300:raise ValueError('Runtime outside 10..300 seconds')
    engine=Engine(ROOT,args.spec.resolve())
    plan=engine.plan()
    if not plan['parts']['image']['reusable']:raise ValueError('No compatible verified physical-profile image receipt; UEFI validation pending')
    for path in (args.firmware,args.vars):
        if not path.is_file():raise ValueError('Missing UEFI firmware')
    evidence=ROOT/'build/comos-s-uefi';evidence.mkdir(parents=True,exist_ok=True)
    destination=evidence/'serial.log'
    if destination.exists():raise ValueError('Preserve earlier virtual evidence; move it explicitly before another run')
    with tempfile.TemporaryDirectory(prefix='comos-s-uefi-') as temp:
        private=Path(temp)/'vars.fd';shutil.copyfile(args.vars,private)
        command=['qemu-system-x86_64','-machine','q35','-accel','tcg','-m','2048','-smp','2',
                 '-drive','if=pflash,format=raw,readonly=on,file='+str(args.firmware),
                 '-drive','if=pflash,format=raw,file='+str(private),
                 '-drive','if=virtio,format=raw,snapshot=on,file='+str(engine.out/'images/comos-s-disk.img'),
                 '-nic','none','-display','none','-monitor','none','-serial','stdio','-no-reboot']
        try:
            with destination.open('x') as log: subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,timeout=args.seconds,check=True)
        except subprocess.TimeoutExpired: pass
    log=destination.read_text(errors='replace')
    if not re.search(r'comos-s login:',log):raise ValueError('UEFI candidate did not reach serial login; inspect '+str(destination))
    print(json.dumps({'state':'serial-login-observed','scope':'virtual-offline-headless-only','log':str(destination),
                      'pending':['root-RO guest assertion','network','authentication','recovery','physical acceptance']}))


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,subprocess.SubprocessError) as exc:sys.exit('REFUSED: '+str(exc))
