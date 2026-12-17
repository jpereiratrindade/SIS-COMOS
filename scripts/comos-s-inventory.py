#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only target inventory, JSON on stdout. No root, mounts or network changes."""
import json
from pathlib import Path
import socket
import subprocess
from datetime import datetime, timezone


def query(argv, json_output=False):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=15,
                                stdin=subprocess.DEVNULL)
        return {'exit_code': result.returncode,
                'value': json.loads(result.stdout) if json_output and result.returncode == 0 else result.stdout.strip(),
                'error': result.stderr.strip()}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return {'exit_code': None, 'value': None, 'error': type(exc).__name__}


def main():
    print(json.dumps({
        'schema': 'comos.target.inventory.v1',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'hostname': socket.gethostname(),
        'scope': 'read-only inventory; no disk/content/network acceptance',
        'uefi': Path('/sys/firmware/efi').is_dir(),
        'os_release': Path('/etc/os-release').read_text(),
        'kernel': query(['uname', '-srmo']),
        'cpu': query(['lscpu', '-J'], True),
        'memory': Path('/proc/meminfo').read_text().splitlines()[:3],
        'disks': query(['lsblk', '-J', '-b', '-o', 'NAME,PATH,SIZE,TYPE,TRAN,MODEL,SERIAL,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS'], True),
        'addresses': query(['ip', '-j', 'address'], True),
        'routes': query(['ip', '-j', 'route'], True),
        'pci': query(['lspci', '-nn']),
        'dns': query(['resolvectl', 'dns']),
    }, indent=2))


if __name__ == '__main__':
    main()
