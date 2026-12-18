#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Publish ONLY the first approved SIS-CAVEMAN artifact; no installation."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
for lib in (ROOT/'foundation/python', Path('/usr/lib/comos')):
    if (lib/'pkg_manager.py').is_file():
        sys.path.insert(0, str(lib))
        break
from pkg_manager import build_repo_index

NAME = 'sis-caveman-0.1.0-comos.1.comos-pkg.tar'
PIN = '4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5'
ARCHIVE = 'd24c7eb1326380bf03f226be65c5c8c2fa4d765e0a3dbe237ff548f053a2ca0b'
SIGNER = 'comos-official-exp01'


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def safe(path):
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('symlink refused: '+str(path))


def read_regular(path, limit):
    safe(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('regular bounded file required')
        data = f.read(limit+1)
        if len(data) > limit:
            raise ValueError('file exceeded size limit')
        return data


def write_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)


def publish(base, index_sha, archive_sha=ARCHIVE, key_pin=PIN, signer=SIGNER):
    base = Path(base)
    repo = base/'data/pkg-repo'
    admin = base/'data/pkg-repo-admin'
    validated = base/'data/pkg-repo-staging/validated'
    incoming = base/'data/pkg-repo-staging/incoming'/NAME
    for path in (repo, admin, validated):
        safe(path)
        st = path.stat()
        if not path.is_dir() or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ValueError('administrative directory required: '+str(path))
    lock = os.open(admin/'publish.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = read_regular(repo/'index.json', 4*1024*1024)
        if digest(old) != index_sha:
            raise ValueError('catalog changed since inspection')
        index = json.loads(old)
        if index.get('schema') != 'comos.pkg.index.v1' or index.get('packages') != []:
            raise ValueError('only an empty official index is supported')
        if any(repo.glob('*.comos-pkg.tar')) or os.path.lexists(repo/NAME):
            raise ValueError('existing archives require manual review')
        raw = read_regular(incoming, 1024*1024)
        if digest(raw) != archive_sha:
            raise ValueError('candidate hash differs from reviewed artifact')
        key = read_regular(repo/'trust'/f'{signer}.pub.pem', 65536)
        if digest(key) != key_pin:
            raise ValueError('official key pin mismatch')
        # Private snapshot; the operator-owned incoming file is never used again.
        work = Path(tempfile.mkdtemp(prefix='caveman-first-', dir=validated))
        candidate_repo = work/'repository'
        candidate_repo.mkdir(mode=0o700)
        trust = work/'trust'
        trust.mkdir(mode=0o700)
        write_new(trust/f'{signer}.pub.pem', key, 0o400)
        write_new(candidate_repo/NAME, raw, 0o644)
        write_new(work/'index-before.json', old, 0o600)
        result = build_repo_index(candidate_repo, trust, expect_role='server')
        entries = result['packages']
        if len(entries) != 1 or entries[0]['archive_sha256'] != archive_sha:
            raise ValueError('candidate index mismatch')
        man = entries[0]['manifest']
        if (man['name'], man['version'], man['signer'], man['category'], man['license']) != (
                'sis-caveman', '0.1.0-comos.1', signer, 'app', 'GPL-3.0-only'):
            raise ValueError('unexpected first package identity')
        new_index = (candidate_repo/'index.json').read_bytes()
        if read_regular(repo/'index.json', 4*1024*1024) != old:
            raise ValueError('catalog changed before publication')
        # Both dirs must share a filesystem; link fails safely if they do not.
        # Archive is immutable by convention, and published before index switch.
        transfer = work/'archive-to-publish'
        write_new(transfer, raw, 0o644)
        os.link(transfer, repo/NAME, follow_symlinks=False)
        transfer.unlink()
        syncdir(work)
        syncdir(repo)
        # If interrupted before switching, leave unindexed archive for review.
        # Never overwrite an archive or attempt automatic removal on uncertainty.
        os.replace(candidate_repo/'index.json', repo/'index.json')
        syncdir(repo)
        receipt = dict(state='PUBLISHED', archive_sha256=archive_sha,
                       index_before_sha256=index_sha,
                       index_after_sha256=digest(new_index), transaction=str(work),
                       store_modified=False, root_modified=False)
        write_new(work/'receipt.json', (json.dumps(receipt, indent=2)+'\n').encode(), 0o600)
        syncdir(work)
        return receipt
    finally:
        os.close(lock)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--expected-index-sha256', required=True)
    p.add_argument('--qemu-accepted', action='store_true', required=True,
                   help='operator attests exact archive accepted in disposable COMOS-S')
    args = p.parse_args()
    if os.geteuid() != 0:
        p.error('administrative publication requires root; not package installation')
    if not re.fullmatch('[a-f0-9]{64}', args.expected_index_sha256):
        p.error('invalid catalog pin')
    mounts = [line.split() for line in Path('/proc/mounts').read_text().splitlines()]
    if not any(m[1]=='/' and 'ro' in m[3].split(',') for m in mounts):
        p.error('installed root must remain read-only')
    if not any(m[1]=='/data' and 'rw' in m[3].split(',') for m in mounts):
        p.error('persistent /data mount required')
    print(json.dumps(publish(Path('/'), args.expected_index_sha256), indent=2))


if __name__ == '__main__':
    main()
