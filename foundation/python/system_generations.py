# SPDX-License-Identifier: GPL-3.0-only
"""Signed system-generation staging. Candidate selection never activates a boot slot."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from pkg_manager import validate_ed25519_pubkey


def regular(base, name):
    path = base/name
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(base.resolve()):
        raise ValueError('Expected confined regular generation artifact')
    return path


def sha(path):
    with path.open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def atomic(path, value):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True); stream.write('\n'); stream.flush(); os.fsync(stream.fileno())
        os.replace(temp, path); sync_dir(path.parent)
    finally:
        if os.path.exists(temp): os.unlink(temp)


def inspect(bundle, key, profile):
    bundle = Path(bundle).resolve()
    manifest = regular(bundle, 'manifest.json')
    signature = regular(bundle, 'manifest.sig')
    if manifest.stat().st_size > 65536 or signature.stat().st_size != 64: raise ValueError('Invalid signed manifest size')
    validate_ed25519_pubkey(Path(key))
    # Ed25519 signature authenticates exact manifest bytes; hashes bind the artifacts.
    subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(key), '-rawin',
                    '-in', str(manifest), '-sigfile', str(signature)], check=True, timeout=10, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    obj = json.loads(manifest.read_text())
    if not isinstance(obj, dict) or set(obj) != {'schema', 'generation', 'profile', 'artifacts', 'state_schema'}:
        raise ValueError('Unexpected manifest fields')
    if obj['schema'] != 'comos.system.generation.v1' or obj['profile'] != profile or obj['state_schema'] != 'comos.server.state.v1':
        raise ValueError('Incompatible generation profile/state')
    if not isinstance(obj['generation'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', obj['generation']): raise ValueError('Invalid generation name')
    if not isinstance(obj['artifacts'], dict) or set(obj['artifacts']) != {'bzImage', 'rootfs.ext2'}: raise ValueError('Unexpected artifact set')
    for name, expected in obj['artifacts'].items():
        path = regular(bundle, name)
        limit = 64*1024**2 if name == 'bzImage' else 2*1024**3
        if not 0 < path.stat().st_size <= limit: raise ValueError('Generation artifact outside size limits')
        if not isinstance(expected, str) or not re.fullmatch(r'[0-9a-f]{64}', expected) or sha(path) != expected:
            raise ValueError('Generation integrity failure')
    return obj


class Store:
    def __init__(self, directory, key, profile):
        self.root, self.key, self.profile = Path(directory), Path(key), profile
        # A caller must explicitly create the authorized store, never implicitly on absent /data.
        info = self.root.lstat()
        if self.root.is_symlink() or not self.root.is_dir() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError('Store must be an explicit private directory owned by caller')
        for parent in (self.root, *self.root.parents):
            if parent.is_symlink(): raise ValueError('Symlink in generation store path')
        if not self.key.is_file() or self.key.is_symlink(): raise ValueError('Missing trust anchor')

    def stage(self, bundle):
        obj = inspect(bundle, self.key, self.profile)
        required = sum(regular(Path(bundle), n).stat().st_size for n in ('manifest.json', 'manifest.sig', *obj['artifacts']))
        if shutil.disk_usage(self.root).free < required + 64*1024**2: raise ValueError('Insufficient free space with recovery reserve')
        if sum(p.is_dir() for p in self.root.iterdir()) >= 64: raise ValueError('Generation count limit reached')
        target = self.root/obj['generation']
        if target.exists() or target.is_symlink(): raise ValueError('Generation already exists; never overwrite')
        temp = Path(tempfile.mkdtemp(prefix='.staging-', dir=self.root))
        try:
            for name in ('manifest.json', 'manifest.sig', *obj['artifacts']):
                source = regular(Path(bundle), name)
                with source.open('rb') as src, (temp/name).open('xb') as dst:
                    shutil.copyfileobj(src, dst); dst.flush(); os.fsync(dst.fileno())
            # Reverify copied bytes, catching source mutation during copy.
            if inspect(temp, self.key, self.profile) != obj: raise ValueError('Bundle changed during copy')
            sync_dir(temp)
            os.rename(temp, target); sync_dir(self.root)
        finally:
            if temp.exists(): shutil.rmtree(temp)
        return {'generation': obj['generation'], 'state': 'staged', 'boot_activation': 'not-implemented; refused'}

    def select_candidate(self, generation, rollback=False):
        if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}', generation): raise ValueError('Invalid generation')
        directory = self.root/generation
        if directory.is_symlink(): raise ValueError('Symlinked generation')
        inspect(directory, self.key, self.profile)
        pointer = self.root/'candidate.json'
        before = json.loads(regular(self.root, 'candidate.json').read_text()) if pointer.exists() else None
        if rollback and (not before or before.get('previous') != generation):
            raise ValueError('Rollback candidate must match the recorded previous generation')
        value = {'generation': generation, 'previous': before['generation'] if before else None,
                 'scope': 'staging-only', 'boot_activation': False}
        atomic(pointer, value)
        return value


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['inspect', 'stage', 'select-candidate', 'rollback-candidate'])
    parser.add_argument('source')
    parser.add_argument('--store', type=Path, default=Path('/data/state/system-generations'))
    parser.add_argument('--key', type=Path, default=Path('/etc/comos/trust/system.pub'))
    args = parser.parse_args()
    try:
        if args.action == 'inspect': result = inspect(Path(args.source), args.key, 'comos-s-physical')
        else:
            if os.geteuid() != 0: raise ValueError('Generation changes require explicit local root authority')
            from server_runtime import secure, storage_ready
            secure(args.key)
            secure(args.store, mode=0o700, directory=True)
            if not storage_ready(): raise ValueError('Verified persistent storage required')
            # No caller-selected production directories or trust roots.
            if args.store != Path('/data/state/system-generations') or args.key != Path('/etc/comos/trust/system.pub'):
                raise ValueError('Production store/trust anchor are fixed')
            store = Store(args.store, args.key, 'comos-s-physical')
            lock = args.store/'.lock'
            if lock.is_symlink(): raise ValueError('Unsafe lock')
            with lock.open('a') as stream:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = store.stage(Path(args.source)) if args.action == 'stage' else store.select_candidate(args.source, args.action == 'rollback-candidate')
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc: sys.exit('REFUSED: '+str(exc))
