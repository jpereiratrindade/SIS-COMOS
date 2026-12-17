#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Private UEFI rehearsal on the build host, with a persistent qcow2 overlay.

No physical devices or direct kernel boot. User-mode networking exposes only a
loopback SSH forward. Base GPT/component ranges are verified before first use.
QMP commands apply only to this private VM, never a host service.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
from installation import sha, verify_file
from part_contracts import Engine


def qmp(directory, action, arguments=None):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(8); sock.connect(str(directory/'qmp.sock'))
        stream = sock.makefile('rwb', buffering=0)
        json.loads(stream.readline())
        def request(command, args=None):
            payload = {'execute': command, 'id': command}
            if args: payload['arguments'] = args
            stream.write((json.dumps(payload)+'\n').encode())
            while True:
                line = stream.readline()
                if not line: raise ValueError('VM monitor closed')
                result = json.loads(line)
                if result.get('id') == command:
                    if 'error' in result: raise ValueError('VM monitor error: '+str(result['error']))
                    return result.get('return')
        request('qmp_capabilities')
        return request(action, arguments)


def start(directory, port, recovery):
    directory = directory.absolute()
    if directory.resolve() != directory or directory.is_symlink(): raise ValueError('Canonical private VM directory required')
    if directory.exists(): raise ValueError('Use a new VM directory; preserve existing evidence')
    engine = Engine(ROOT, ROOT/'contracts/server-development-parts.json')
    if not engine.plan()['parts']['image']['reusable']: raise ValueError('Verified compatible image receipt required')
    binaries = engine.out/'images'
    manifest_sha = sha(binaries/'installation-manifest.json')
    verify_file(binaries, binaries/'comos-s-installed.img', manifest_sha)
    directory.mkdir(mode=0o700, parents=True)
    firmware = Path('/usr/share/edk2/ovmf')
    code, variables = firmware/'OVMF_CODE.fd', firmware/'OVMF_VARS.fd'
    if not code.is_file() or not variables.is_file(): raise ValueError('UEFI firmware missing')
    shutil.copyfile(variables, directory/'vars.fd')
    subprocess.run(['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b',
                    str(binaries/'comos-s-installed.img'), str(directory/'disk.qcow2')], check=True)
    policy = json.loads((ROOT/'build/comos-s-exp02-inputs/overlay/etc/comos/server.json').read_text())
    mac = policy['network']['mac']
    argv = ['qemu-system-x86_64', '-name', 'comos-s-exp02-private-rehearsal',
            '-machine', 'q35', '-accel', 'kvm', '-cpu', 'host', '-m', '2048', '-smp', '2',
            '-drive', 'if=pflash,format=raw,readonly=on,file='+str(code),
            '-drive', 'if=pflash,format=raw,file='+str(directory/'vars.fd'),
            '-drive', 'if=virtio,format=qcow2,file='+str(directory/'disk.qcow2'),
            '-netdev', 'user,id=net0,hostfwd=tcp:127.0.0.1:'+str(port)+'-:22',
            '-device', 'e1000,netdev=net0,mac='+mac,
            '-display', 'none', '-vga', 'none', '-monitor', 'none',
            '-serial', 'file:'+str(directory/'serial.log'),
            '-qmp', 'unix:'+str(directory/'qmp.sock')+',server=on,wait=off',
            '-pidfile', str(directory/'pid'), '-daemonize']
    with (directory/'qemu-start.log').open('x') as log:
        subprocess.run(argv, check=True, stdout=log, stderr=subprocess.STDOUT)
    record = {'schema': 'comos.vm.rehearsal.v1', 'state': 'STARTED_UNACCEPTED',
              'manifest_sha256': manifest_sha, 'argv': argv, 'ssh_forward': '127.0.0.1:'+str(port),
              'requested_mode': 'recovery' if recovery else 'normal', 'physical_installation': False}
    (directory/'launch.json').write_text(json.dumps(record, indent=2)+'\n')
    if recovery:
        for _ in range(200):
            text = (directory/'serial.log').read_text(errors='replace')
            if 'COMOS-S EXP02 development' in text and 'COMOS-S EXP02 recovery' in text:
                qmp(directory, 'human-monitor-command', {'command-line': 'sendkey down'})
                time.sleep(0.2)
                qmp(directory, 'human-monitor-command', {'command-line': 'sendkey ret'})
                break
            time.sleep(0.1)
        else: raise ValueError('GRUB recovery menu was not observed; VM retained for inspection')
    print(json.dumps(record))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, required=True)
    sub = parser.add_subparsers(dest='action', required=True)
    launch = sub.add_parser('start'); launch.add_argument('--ssh-port', type=int, default=22269)
    launch.add_argument('--recovery', action='store_true')
    sub.add_parser('status'); sub.add_parser('stop')
    args = parser.parse_args()
    try:
        if args.action == 'start':
            if not 1024 <= args.ssh_port <= 65535: raise ValueError('Unprivileged forward port required')
            start(args.directory, args.ssh_port, args.recovery)
        else:
            directory = args.directory.absolute()
            if directory.is_symlink() or directory.stat().st_uid != os.getuid() or directory.stat().st_mode & 0o077:
                raise ValueError('Private caller-owned VM state required')
            print(json.dumps(qmp(directory, 'quit' if args.action == 'stop' else 'query-status')))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, 'REFUSED/FAILED: '+str(exc)+'\n')


if __name__ == '__main__': main()
