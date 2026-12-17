# SPDX-License-Identifier: GPL-3.0-only
"""One-shot GRUB A/B trial state and bounded boot confirmation.

GRUB consumes a trial before starting its kernel. A panic reboots into the
confirmed slot; userspace confirms only after local health passes. This module
does not repartition a disk or write a system slot. A stalled kernel still needs
a functioning hardware watchdog or an external reset.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

HEADER = b'# GRUB Environment Block\n'


def encode_env(saved='A', trial=''):
    if saved not in ('A', 'B') or trial not in ('', 'A', 'B') or trial == saved:
        raise ValueError('Invalid confirmed/trial slots')
    value = HEADER+f'saved_slot={saved}\ntrial_slot={trial}\n'.encode('ascii')
    return value.ljust(1024, b'#')


def decode_env(raw):
    if len(raw) != 1024 or not raw.startswith(HEADER): raise ValueError('Invalid GRUB environment')
    text = raw[len(HEADER):].decode('ascii')
    values = {}
    for line in text.splitlines():
        if line.startswith('#'): continue
        key, value = line.split('=', 1)
        if key not in ('saved_slot', 'trial_slot') or key in values: raise ValueError('Unexpected GRUB variable')
        values[key] = value
    if set(values) != {'saved_slot', 'trial_slot'}: raise ValueError('Incomplete slot state')
    encode_env(values['saved_slot'], values['trial_slot'])
    return values


def validate(config):
    if (not isinstance(config, dict) or set(config) != {'schema', 'esp_partuuid', 'slots'}
            or config['schema'] != 'comos.system.ab.v1' or set(config['slots']) != {'A', 'B'}):
        raise ValueError('Invalid A/B policy')
    ids = [config['esp_partuuid'], *config['slots'].values()]
    if len(set(ids)) != 3 or any(str(uuid.UUID(v)) != v for v in ids):
        raise ValueError('A/B requires distinct canonical UUIDs')
    return config


def grub_config(config):
    validate(config)
    return '''serial --unit=0 --speed=115200
terminal_input console serial
terminal_output console serial
set timeout=1
set saved_slot=A
set trial_slot=
load_env -f /EFI/COMOS/grubenv
set selected=A
set boot_trial=0
if [ "$saved_slot" = B ]; then set selected=B; fi
if [ "$trial_slot" = A -o "$trial_slot" = B ]; then
    set requested=$trial_slot
    set trial_slot=
    if save_env -f /EFI/COMOS/grubenv trial_slot; then
        set selected=$requested
        set boot_trial=1
    else
        echo COMOS_AB_TRIAL_REFUSED_ENV_WRITE
    fi
fi
set default=slot-a
if [ "$selected" = B ]; then set default=slot-b; fi
echo COMOS_AB_SELECTED=$selected
''' + ''.join(f'''menuentry 'COMOS slot {slot}' --id slot-{slot.lower()} {{
    linux /EFI/COMOS/{slot}/bzImage root=PARTUUID={config['slots'][slot]} rootwait=20 ro rootflags=noload console=tty0 console=ttyS0,115200n8 panic=10 comos.slot={slot} comos.trial=${{boot_trial}}
}}
''' for slot in ('A', 'B'))


def device(partuuid):
    matches = []
    for path in Path('/sys/class/block').iterdir():
        values = dict(line.split('=', 1) for line in (path/'uevent').read_text().splitlines() if '=' in line)
        if values.get('PARTUUID') == partuuid: matches.append(path)
    if len(matches) != 1: raise ValueError('Partition UUID must identify one device')
    return matches[0]


def write_env(path, saved, trial=''):
    if path.is_symlink() or not path.is_file(): raise ValueError('Existing regular GRUB environment required')
    decode_env(path.read_bytes())
    descriptor, temporary = tempfile.mkstemp(prefix='.grubenv-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(encode_env(saved, trial)); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(temporary): os.unlink(temporary)


def confirm():
    from server_runtime import recovery, secure
    if recovery(): return {'state': 'DISABLED_RECOVERY'}
    policy = Path('/etc/comos/ab.json')
    if not policy.exists(): return {'state': 'DISABLED'}
    if os.geteuid() != 0: raise ValueError('Root authority required')
    config = validate(json.loads(secure(policy).read_text()))
    args = Path('/proc/cmdline').read_text().split()
    def param(name):
        found = [arg.split('=', 1)[1] for arg in args if arg.startswith(name+'=')]
        if len(found) != 1: raise ValueError('Missing/duplicate boot parameter: '+name)
        return found[0]
    slot = param('comos.slot')
    if slot not in config['slots'] or param('root') != 'PARTUUID='+config['slots'][slot]:
        raise ValueError('Booted slot differs from sealed A/B policy')
    if param('comos.trial') != '1': return {'state': 'CONFIRMED_BOOT', 'slot': slot}
    subprocess.run(['/usr/bin/comos-status', '--json'], check=True, timeout=15, stdout=subprocess.DEVNULL)
    if Path('/etc/comos/roles.json').exists():
        subprocess.run(['/usr/bin/python3', '-B', '/usr/lib/comos/server_roles.py'], check=True, timeout=10, stdout=subprocess.DEVNULL)
    root = device(config['slots'][slot])
    esp = device(config['esp_partuuid'])
    if root.resolve().parent != esp.resolve().parent:
        raise ValueError('ESP and booted root must belong to the same disk')
    mount = Path('/run/comos/boot-esp')
    mount.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure(mount, mode=0o700, directory=True)
    if os.path.ismount(mount): raise ValueError('Refuse to reuse an existing mount')
    subprocess.run(['/bin/mount', '-t', 'vfat', '-o', 'rw,nosuid,nodev,noexec', '/dev/'+esp.name, str(mount)], check=True)
    try:
        env = mount/'EFI/COMOS/grubenv'
        current = decode_env(env.read_bytes())
        if current['trial_slot']: raise ValueError('Trial was not consumed by GRUB')
        write_env(env, slot)
    finally: subprocess.run(['/bin/umount', str(mount)], check=True)
    return {'state': 'TRIAL_CONFIRMED', 'slot': slot}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('confirm',))
    parser.parse_args()
    try: print(json.dumps(confirm()))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc: sys.exit('REFUSED: '+str(exc))
