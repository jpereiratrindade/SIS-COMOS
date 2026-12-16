#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare a private offline policy overlay. Never applies it or writes a device."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'foundation/python'))
from server_runtime import validate


def prepare(policy, destination, keys=None, data_partuuid=None, data_fsuuid=None, local_hash=None):
    config=validate(json.loads(Path(policy).read_text()))
    destination=Path(destination).absolute()
    base=ROOT/'build/provisioning'
    if destination.parent!=base or destination.is_symlink() or destination.exists():
        raise ValueError('Use a new direct child of workspace/build/provisioning')
    if destination.resolve()!=destination:raise ValueError('Symlinked provisioning destination')
    if bool(data_partuuid)!=bool(data_fsuuid):raise ValueError('Both persistent data identities required')
    if data_partuuid:
        data_partuuid=str(uuid.UUID(data_partuuid));data_fsuuid=str(uuid.UUID(data_fsuuid))
        if data_partuuid=='8a0c940c-06d2-46eb-9fa1-0fc905c04e01':raise ValueError('Data partition aliases system root')
    if config['ssh']['enabled'] and (not keys or not data_partuuid):raise ValueError('SSH requires explicit public keys and persistent data identities')
    key_bytes=None
    if keys:
        key_path=Path(keys)
        if key_path.is_symlink() or not key_path.is_file() or key_path.stat().st_size>65536:raise ValueError('Invalid key file')
        key_bytes=key_path.read_bytes()
        for line in key_bytes.decode().splitlines():
            if not line.startswith('ssh-ed25519 '):raise ValueError('Only plain Ed25519 public keys are qualified')
        if not key_bytes.strip():raise ValueError('Empty operator keys')
        subprocess.run(['ssh-keygen','-l','-f',str(key_path)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    password='*' # impossible password, without Linux's ! account-lock prefix
    if local_hash:
        path=Path(local_hash)
        if path.is_symlink() or not path.is_file() or path.stat().st_size>1024:raise ValueError('Invalid local hash file')
        password=path.read_text().strip()
        if not re.fullmatch(r'\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}',password):
            raise ValueError('Only qualified SHA512-crypt hashes accepted for local operator login')
    base.mkdir(parents=True,exist_ok=True)
    destination.mkdir(mode=0o700)
    try:
        config_dir=destination/'overlay/etc/comos';config_dir.mkdir(parents=True,mode=0o755)
        (config_dir/'server.json').write_text(json.dumps(config,indent=2)+'\n')
        profile=(ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/profile.conf').read_text()
        if data_partuuid:profile=profile.replace('COMOS_DATA_PARTUUID=','COMOS_DATA_PARTUUID='+data_partuuid).replace('COMOS_DATA_FS_UUID=','COMOS_DATA_FS_UUID='+data_fsuuid)
        (config_dir/'profile.conf').write_text(profile)
        if key_bytes:
            folder=config_dir/'authorized_keys';folder.mkdir()
            (folder/'operator').write_bytes(key_bytes);(folder/'operator').chmod(0o644)
        users=destination/'users.txt'
        users.write_text('operator 1001 operator 1001 '+password+' /home/operator /bin/sh - COMOS-S operator\n'
                         'sisjob 1002 sisjob 1002 ! /data/jobs /bin/false - COMOS-S computation\n'
                         'comoss 1000 comoss 1000 ! /data/server /bin/false - COMOS-S persistent service data\n')
        users.chmod(0o600)
        (destination/'README.txt').write_text('PREPARED ONLY. Not installed or accepted.\n'
            'Review and declare overlay/users in a dedicated contract/configuration before building.\n'
            'Host SSH key must already exist on explicitly authorized storage; never generated at boot.\n'
            'Local operator access grants no implicit root or job authority.\n')
    except BaseException:
        shutil.rmtree(destination);raise
    return destination


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--policy',type=Path,required=True);parser.add_argument('--destination',type=Path,required=True)
    parser.add_argument('--operator-keys',type=Path);parser.add_argument('--data-partuuid');parser.add_argument('--data-fsuuid')
    parser.add_argument('--local-operator-hash',type=Path)
    args=parser.parse_args()
    try:
        dest=prepare(args.policy,args.destination,args.operator_keys,args.data_partuuid,args.data_fsuuid,args.local_operator_hash)
        print('Private overlay prepared:',dest,'(no installation or activation)')
    except (OSError,ValueError,subprocess.SubprocessError) as exc:sys.exit('REFUSED: '+str(exc))


if __name__=='__main__':main()
