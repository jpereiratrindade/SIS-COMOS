# SPDX-License-Identifier: GPL-3.0-only
"""Opt-in role storage preparation. Existing data is verified, never reassigned."""
import json
import os
from pathlib import Path
import pwd
import stat
import sys

ROLES = {'admin': 1100, 'dev': 1101, 'normal': 1102}


def directory(path, uid=0, mode=0o700):
    if path.exists() or path.is_symlink():
        value = path.lstat()
        if (not stat.S_ISDIR(value.st_mode) or value.st_uid != uid or value.st_gid != uid
                or stat.S_IMODE(value.st_mode) != mode):
            raise ValueError('Existing role directory has incompatible authority: '+str(path))
    else:
        path.mkdir(mode=mode)
        os.chown(path, uid, uid)


def prepare():
    from server_runtime import recovery, secure, storage_ready
    config = Path('/etc/comos/roles.json')
    if not config.exists() or recovery(): return {'state': 'DISABLED'}
    secure(config)
    if json.loads(config.read_text()) != {'schema': 'comos.roles.v1'}:
        raise ValueError('Unsupported roles policy')
    if not storage_ready() or not os.path.ismount('/opt/comos-dev'):
        raise ValueError('Verified data and mounted development storage required')
    for role, uid in ROLES.items():
        account = pwd.getpwnam(role)
        if (account.pw_uid, account.pw_gid, account.pw_dir) != (uid, uid, '/data/'+role):
            raise ValueError('Unexpected role identity: '+role)
    secure('/data', directory=True)
    secure('/opt/comos-dev', directory=True)
    for role, uid in ROLES.items(): directory(Path('/data')/role, uid)
    users = Path('/opt/comos-dev/users')
    directory(users, 0, 0o755)
    dev = users/'dev'
    directory(dev, ROLES['dev'])
    for name in ('projects', 'packages'): directory(dev/name, ROLES['dev'])
    toolchains = dev/'toolchains'
    if not toolchains.exists() and not toolchains.is_symlink():
        toolchains.symlink_to('../../toolchains')
    if not toolchains.is_symlink() or os.readlink(toolchains) != '../../toolchains':
        raise ValueError('Unexpected developer SDK link')
    return {'state': 'READY', 'roles': ROLES, 'administrative_role': 'admin'}


if __name__ == '__main__':
    try: print(json.dumps(prepare()))
    except (OSError, KeyError, ValueError) as exc: sys.exit('REFUSED: '+str(exc))
