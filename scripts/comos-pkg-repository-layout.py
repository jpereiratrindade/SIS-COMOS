#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Organize the existing COMOS repository without changing root, boot or packages.

Archives the initial experiment outside HTTP, then publishes an empty official
index. No development package is invented, signed or installed by this tool.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import tempfile
import time

PIN = '4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5'
CONFIG = '''# COMOS-PKG official repository; source explicitly in the operator shell.
# Native CLI still requires a URL. This file does not replace trust-add.
COMOS_PKG_REPO_URL=http://127.0.0.1:8080
COMOS_PKG_REPO_LAN_URL=http://10.163.80.169:8080
COMOS_PKG_REPO_SIGNER=comos-official-exp01
COMOS_PKG_REPO_KEY=/etc/comos/trust/packages/comos-official-exp01.pub.pem
COMOS_PKG_REPO_KEY_SHA256=''' + PIN + '\n'


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024*1024), b''):
            value.update(chunk)
    return value.hexdigest()


def safe(path):
    """Reject symlinks in every existing ancestor, including fixture ancestors."""
    for item in (path, *path.parents):
        if item.is_symlink():
            raise ValueError('Symlink refused: '+str(item))


def atomic(path, content, mode=0o644, uid=None, gid=None):
    safe(path)
    fd, name = tempfile.mkstemp(prefix='.layout-', dir=path.parent)
    try:
        os.fchmod(fd, mode)
        if uid is not None:
            os.fchown(fd, uid, gid)
        with os.fdopen(fd, 'wb') as out:
            out.write(content); out.flush(); os.fsync(out.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(directory)
        finally: os.close(directory)
    finally:
        if os.path.exists(name): os.unlink(name)


def organize(base, uid, gid, expected_index_sha256):
    """base is / on hardware; tests use only a private directory tree."""
    base = Path(base)
    def at(name): return base/name.lstrip('/')
    repo = at('/data/pkg-repo')
    admin = at('/data/pkg-repo-admin')
    archive = at('/data/pkg-repo-experimental/exp01')
    config = at('/data/operator/.config/comos-pkg/repository.env')
    record = admin/'layout.json'
    for name in ('/data', '/opt/comos-dev', '/data/operator', '/opt/comos-dev/projects'):
        path = at(name); safe(path)
        if not path.is_dir(): raise ValueError('Existing persistent path required: '+name)
    for path in (repo, admin, archive, config, record): safe(path)
    if record.exists():
        value = json.loads(record.read_text())
        if value['state'] != 'ORGANIZED': raise ValueError('Incomplete layout requires review')
        if not archive.is_dir() or config.read_text() != CONFIG:
            raise ValueError('Layout/config drift requires review')
        return dict(value, replay='UNCHANGED')
    if archive.exists(): raise ValueError('Preserve existing experimental archive')
    raw = (repo/'index.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_index_sha256:
        raise ValueError('Repository index changed since inventory')
    index = json.loads(raw)
    if index.get('schema') != 'comos.pkg.index.v1' or not isinstance(index.get('packages'), list):
        raise ValueError('Invalid original catalog')
    expected = set()
    for entry in index['packages']:
        name = entry['file']
        if not re.fullmatch(r'[a-z0-9][a-z0-9._+-]*\.comos-pkg\.tar', name):
            raise ValueError('Unsafe archive name')
        path = repo/name; safe(path)
        if not path.is_file() or sha(path) != entry['archive_sha256']:
            raise ValueError('Experimental package integrity failed')
        expected.add(name)
    if {p.name for p in repo.glob('*.comos-pkg.tar')} != expected:
        raise ValueError('Unindexed packages require review')
    for path in repo.rglob('*'):
        safe(path)
        if not (path.is_file() or path.is_dir()): raise ValueError('Special file refused')
    key = repo/'trust/comos-official-exp01.pub.pem'
    if sha(key) != PIN: raise ValueError('Official public key changed')
    if config.exists() and config.read_text() != CONFIG:
        raise ValueError('Preserve existing client configuration')
    dirs = [('/data/pkg-repo-admin', 0o700, os.geteuid(), os.getegid()),
            ('/data/pkg-repo-staging', 0o755, os.geteuid(), os.getegid()),
            ('/data/pkg-repo-staging/incoming', 0o700, uid, gid),
            ('/data/pkg-repo-staging/validated', 0o700, os.geteuid(), os.getegid()),
            ('/data/pkg-repo-experimental', 0o755, os.geteuid(), os.getegid()),
            ('/opt/comos-dev/pkg-build', 0o700, uid, gid),
            ('/data/operator/.config', 0o700, uid, gid),
            ('/data/operator/.config/comos-pkg', 0o700, uid, gid)]
    # Validate all existing paths before creating anything.
    for name, mode, owner, group in dirs:
        path = at(name); safe(path)
        if path.exists():
            info = path.stat()
            if not path.is_dir() or info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode:
                raise ValueError('Existing ownership/mode requires review: '+name)
    for name, mode, owner, group in dirs:
        path = at(name)
        path.mkdir(mode=mode, exist_ok=True)
        os.chown(path, owner, group)
    # A full independent copy is verified before changing the served catalog.
    shutil.copytree(repo, archive)
    for path in repo.rglob('*'):
        if path.is_file() and sha(path) != sha(archive/path.relative_to(repo)):
            raise ValueError('Experimental backup readback failed')
    atomic(admin/'index-before.json', raw, 0o600)
    atomic(config, CONFIG.encode(), 0o600, uid, gid)
    empty = (json.dumps({'schema': 'comos.pkg.index.v1', 'created_unix': int(time.time()),
                         'packages': []}, indent=2)+'\n').encode()
    try:
        atomic(repo/'index.json', empty)
        for name in expected: (repo/name).unlink()
        value = {'schema': 'comos.pkg.repository.layout.v1', 'state': 'ORGANIZED',
                 'official_root': '/data/pkg-repo', 'experimental_archive': '/data/pkg-repo-experimental/exp01',
                 'staging': '/data/pkg-repo-staging', 'build': '/opt/comos-dev/pkg-build',
                 'client_config': '/data/operator/.config/comos-pkg/repository.env',
                 'official_url': 'http://127.0.0.1:8080', 'lan_url': 'http://10.163.80.169:8080',
                 'previous_index_sha256': hashlib.sha256(raw).hexdigest(),
                 'initial_official_index_sha256': hashlib.sha256(empty).hexdigest(),
                 'archived_packages': sorted(expected), 'installed_packages_changed': False,
                 'root_or_boot_changed': False, 'publication_enabled': False}
        atomic(record, (json.dumps(value, indent=2)+'\n').encode(), 0o600)
        os.sync()
        return value
    except BaseException:
        for name in expected:
            atomic(repo/name, (archive/name).read_bytes())
        atomic(repo/'index.json', raw)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected-index-sha256', required=True)
    parser.add_argument('--apply', action='store_true', required=True)
    args = parser.parse_args()
    if os.geteuid() != 0: parser.error('Administrative execution required')
    if not re.fullmatch('[a-f0-9]{64}', args.expected_index_sha256): parser.error('Invalid index pin')
    mounts = [line.split() for line in Path('/proc/mounts').read_text().splitlines()]
    if 'ro' not in next(line for line in mounts if line[1]=='/')[3].split(','):
        raise ValueError('Installed root must remain RO')
    for name in ('/data', '/opt/comos-dev'):
        if not any(m[1]==name and 'rw' in m[3].split(',') for m in mounts):
            raise ValueError('Persistent mount unavailable: '+name)
    operator = pwd.getpwnam('operator')
    print(json.dumps(organize(Path('/'), operator.pw_uid, operator.pw_gid,
                             args.expected_index_sha256), indent=2))


if __name__ == '__main__': main()
