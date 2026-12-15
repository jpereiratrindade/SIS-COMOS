# SPDX-License-Identifier: GPL-3.0-only
"""Install declared SESSION files into a disposable EXT4 copy, without mounts.

Never mutates the cache image or running system. debugfs writes are confined to
an exclusively created candidate. Authentication contents never enter receipts.
"""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import build_state as state

SAFE_PATH = re.compile(r'[A-Za-z0-9_./-]+')
AUTH_FILES = ('/etc/passwd', '/etc/shadow', '/etc/group', '/etc/inittab',
              '/etc/fstab', '/etc/comos/profile.conf')


def debug(image, request, commands, write=False):
    command = ['debugfs'] + (['-w'] if write else []) + ['-R', request, str(image)]
    commands.append(command)
    result = subprocess.run(command, capture_output=True, check=True)
    return result.stdout


def contents(image, name, commands):
    if not SAFE_PATH.fullmatch(name): raise ValueError('Unsupported image path')
    data = debug(image, 'cat '+name, commands)
    if not data: raise ValueError('Required image file missing or empty: '+name)
    return data


def candidate(root, out, dest, mappings, protected):
    original = (out/'images/rootfs.ext4').resolve(strict=True)
    if not original.is_relative_to((out/'images').resolve()) or not original.is_file():
        raise ValueError('Expected finalized rootfs inside cache images')
    image = dest/'session-rootfs.ext4'
    if image.exists() or image.is_symlink(): raise ValueError('Candidate must not exist')
    original_sha = state.sha(original)
    commands = []
    auth = {name: contents(original, name, commands) for name in AUTH_FILES}
    cached_binaries = {}
    for relative in protected:
        if relative.startswith('target/'):
            name = '/'+relative.removeprefix('target/')
            cached_binaries[name] = hashlib.sha256(contents(original, name, commands)).hexdigest()
    with original.open('rb') as source, image.open('xb') as output:
        os.chmod(image, 0o600)
        shutil.copyfileobj(source, output, 1024*1024)
    installed = {}
    for mapping in mappings:
        source = root/mapping['source']; target = '/'+mapping['target']
        if not SAFE_PATH.fullmatch(str(source)) or not SAFE_PATH.fullmatch(target) or '..' in Path(target).parts:
            raise ValueError('Unsupported installation path')
        if source.is_symlink() or not source.resolve().is_relative_to(root.resolve()):
            raise ValueError('SESSION source must remain a regular workspace file')
        debug(image, 'rm '+target, commands, write=True)
        debug(image, 'write '+str(source)+' '+target, commands, write=True)
        mode = int(mapping.get('mode', '0755'), 8)
        for field, value in [('uid','0'), ('gid','0'), ('mode','0'+format(0o100000 | mode, 'o'))]:
            debug(image, 'set_inode_field '+target+' '+field+' '+value, commands, write=True)
        data = contents(image, target, commands)
        if data != source.read_bytes(): raise ValueError('SESSION image read-back differs: '+target)
        info = debug(image, 'stat '+target, commands).decode()
        if ('Type: regular' not in info or not re.search(r'User:\s+0\s+Group:\s+0\b', info)
                or not re.search(r'Mode:\s+0?'+format(mode,'o')+r'\b', info)):
            raise ValueError('SESSION target ownership/mode differs: '+target)
        installed[target] = {'sha256': hashlib.sha256(data).hexdigest(), 'uid':0, 'gid':0, 'mode':format(mode,'04o')}
    for name, data in auth.items():
        if contents(image, name, commands) != data: raise ValueError('Authentication/recovery file changed: '+name)
    for name, digest in cached_binaries.items():
        if hashlib.sha256(contents(image, name, commands)).hexdigest() != digest:
            raise ValueError('Protected binary changed inside candidate: '+name)
    if state.sha(original) != original_sha: raise ValueError('Original cache image changed')
    return {'path': str(image), 'sha256': state.sha(image), 'source_rootfs_sha256': original_sha,
            'source_rootfs_unchanged': True, 'authentication_recovery_unchanged': True,
            'protected_image_binaries': cached_binaries, 'installed_files': installed,
            'commands': commands, 'activation': 'disposable image only; no running-system or cache activation'}
