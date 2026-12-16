#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Install an explicit private local-operator hash into a disposable fakeroot tree."""
import os
from pathlib import Path
import re
import sys


def install(target, source):
    target, source = Path(target), Path(source)
    if not target.is_dir() or target.is_symlink() or target == Path('/'):
        raise ValueError('Invalid private rootfs target')
    info = source.lstat()
    if source.is_symlink() or not source.is_file() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('Credential input must be a private regular file owned by builder')
    value = source.read_text().strip()
    if not re.fullmatch(r'\$6\$(?:rounds=[0-9]+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}', value):
        raise ValueError('Invalid qualified console hash')
    shadow = target/'etc/shadow'
    if shadow.is_symlink() or not shadow.is_file(): raise ValueError('Invalid shadow target')
    lines = shadow.read_text().splitlines()
    matches = [i for i, line in enumerate(lines) if line.startswith('operator:')]
    if len(matches) != 1: raise ValueError('Exactly one existing operator account required')
    i = matches[0]; fields = lines[i].split(':')
    fields[1] = value; lines[i] = ':'.join(fields)
    shadow.write_text('\n'.join(lines)+'\n')
    shadow.chmod(0o600)


if __name__ == '__main__':
    try: install(*sys.argv[1:])
    except (OSError, ValueError, TypeError) as exc: sys.exit('REFUSED: '+str(exc))
