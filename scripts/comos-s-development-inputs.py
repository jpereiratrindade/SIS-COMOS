#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Seal a private EXP02 candidate context. No build, activation or device writes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
from server_runtime import validate, development_policy

KERNEL_SHA256 = '6634eb28a413484868fbb37a74578e523df85ea0362c7380c3c7136aa57b1068'


def sha(path):
    with Path(path).open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--operator-keys', type=Path, required=True)
    parser.add_argument('--console-shadow', type=Path, required=True)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--interface', required=True)
    parser.add_argument('--mac', required=True)
    parser.add_argument('--management-cidr', action='append', required=True)
    args = parser.parse_args()
    destination = ROOT/'build/comos-s-exp02-inputs'
    try:
        if destination.exists() or destination.is_symlink(): raise ValueError('Preserve existing sealed inputs')
        plan = json.loads(args.plan.read_text())
        if plan['schema'] != 'comos.install.plan.v1' or plan['changes_applied'] or plan['state'] != 'PLANNED_ONLY':
            raise ValueError('Expected an unapplied installation plan')
        if plan['destination']['serial'] != 'WD-WCC4J0YLSAV2': raise ValueError('This experiment is limited to the agreed test disk')
        parts = {part['name']: part for part in plan['partitions']}
        if set(parts) != {'esp', 'system', 'data', 'development'}: raise ValueError('Unexpected installation layout')
        if sha(args.kernel) != KERNEL_SHA256: raise ValueError('Kernel differs from the physically booted USB candidate')
        keys = args.operator_keys.read_bytes()
        if not keys.strip() or any(not line.startswith('ssh-ed25519 ') for line in keys.decode().splitlines()):
            raise ValueError('Explicit plain Ed25519 operator public keys required')
        subprocess.run(['ssh-keygen', '-l', '-f', str(args.operator_keys)], check=True, stdout=subprocess.DEVNULL)
        info = args.console_shadow.lstat()
        if args.console_shadow.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Console source must be a private builder-owned shadow copy')
        hashes = [line.split(':')[1] for line in args.console_shadow.read_text().splitlines() if line.startswith('operator:')]
        if len(hashes) != 1 or not re.fullmatch(r'\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}', hashes[0]):
            raise ValueError('Qualified existing console hash required')
        sdk = json.loads((args.sdk/'manifest.json').read_text())
        if sdk.get('schema') != 'comos.native.sdk.v1' or sdk.get('state') != 'PREPARED_ONLY':
            raise ValueError('Prepared native SDK manifest required')
        policy = validate({'schema': 'comos.server.v1', 'network': {'enabled': True, 'interface': args.interface,
            'mac': args.mac, 'mode': 'dhcp', 'management_cidrs': args.management_cidr}, 'ssh': {'enabled': True, 'port': 22}, 'services': []})
        profile = (ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/profile.conf').read_text()
        profile = profile.replace('COMOS_DATA_PARTUUID=', 'COMOS_DATA_PARTUUID='+parts['data']['partuuid'])
        profile = profile.replace('COMOS_DATA_FS_UUID=', 'COMOS_DATA_FS_UUID='+parts['data']['fsuuid'])
        dev = ('COMOS_DEV_MODE=partuuid-explicit\nCOMOS_DEV_DEVICE=\n'
               'COMOS_DEV_PARTUUID='+parts['development']['partuuid']+'\n'
               'COMOS_DEV_FS_UUID='+parts['development']['fsuuid']+'\nCOMOS_DEV_UID=1001\nCOMOS_DEV_GID=1001\n')
        development_policy(profile, dev, '')
        destination.mkdir(mode=0o700, parents=True)
        config = destination/'overlay/etc/comos'; config.mkdir(parents=True)
        (config/'profile.conf').write_text(profile)
        (config/'devarea.conf').write_text(dev)
        (config/'server.json').write_text(json.dumps(policy, indent=2)+'\n')
        (config/'authorized_keys').mkdir()
        (config/'authorized_keys/operator').write_bytes(keys)
        (destination/'operator.sha512crypt').write_text(hashes[0]+'\n')
        (destination/'operator.sha512crypt').chmod(0o600)
        (destination/'identity').mkdir(mode=0o700)
        host = destination/'identity/ssh_host_ed25519_key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(host)], check=True)
        shutil.copyfile(args.kernel, destination/'bzImage')
        (destination/'plan.json').write_text(json.dumps(plan, indent=2)+'\n')
        context = {'schema': 'comos.install.context.v1', 'plan_sha256': sha(destination/'plan.json'),
                   'kernel_sha256': KERNEL_SHA256, 'sdk_directory': str(args.sdk.resolve()),
                   'sdk_manifest_sha256': sha(args.sdk/'manifest.json'),
                   'operator_hash_sha256': sha(destination/'operator.sha512crypt'),
                   'host_key_sha256': sha(host), 'operator_keys_sha256': sha(config/'authorized_keys/operator'),
                   'state': 'PREPARED_ONLY', 'administrator': 'operator via sudo; development profile only'}
        (destination/'context.json').write_text(json.dumps(context, indent=2)+'\n')
        print('Private EXP02 context prepared; no installation or activation.')
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        parser.exit(1, 'REFUSED: '+str(exc)+'\n')


if __name__ == '__main__': main()
