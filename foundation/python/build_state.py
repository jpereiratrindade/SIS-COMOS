# SPDX-License-Identifier: GPL-3.0-only
"""Host-only content fingerprints and conservative incremental-build planning.

No make invocation, configuration migration or device access happens here.
Compositions own their source groups; the Foundation owns this state contract.
"""
import fnmatch
import hashlib
import json
import os
import stat
import subprocess
import tempfile
from pathlib import Path

SCHEMA = 'comos.build.state.v1'


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args])


def revision(root):
    return {
        'commit': git(root, 'rev-parse', 'HEAD').decode().strip(),
        'dirty': bool(git(root, 'status', '--porcelain', '--untracked-files=all')),
    }


def inventory(root, patterns):
    """Include tracked + nonignored untracked inputs, deletions and file modes.

    Hash symlink text, never follow links out of the source tree. Gitlinks are
    handled separately by the composition's pinned Foundation revision.
    """
    root = Path(root)
    names = git(root, 'ls-files', '--cached', '--others', '--exclude-standard', '-z')
    result = {}
    for name in sorted(set(os.fsdecode(n) for n in names.split(b'\0') if n)):
        if not any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns):
            continue
        path = root / name
        if path.is_symlink():
            result[name] = {'link': os.readlink(path)}
        elif path.is_file():
            result[name] = {'sha256': sha(path), 'mode': stat.S_IMODE(path.stat().st_mode)}
        elif not path.exists():
            result[name] = {'missing': True}
    return result


def snapshot(root, profile, groups, identity):
    return {'schema': SCHEMA, 'profile': profile, 'identity': identity,
            'groups': {name: inventory(root, patterns) for name, patterns in groups.items()}}


def plan(configured, applied, current):
    """Boundary changes always require a fresh output; never silently reconfigure.

    graph changes require package dirclean + build (local source must resync).
    image changes require finalization, not toolchain/kernel rebuild requests.
    """
    if not configured:
        return {'action': 'configure', 'reason': 'No configuration receipt; preserve existing outputs.'}
    for previous in (configured, applied):
        if previous is None:
            continue
        if (previous.get('schema') != SCHEMA or previous.get('profile') != current['profile']
                or previous.get('identity') != current['identity']
                or previous.get('groups', {}).get('boundary') != current['groups']['boundary']):
            return {'action': 'fresh-output', 'reason': 'Foundation, effective configuration, recipes or toolchain inputs changed.'}
    if applied is None:
        return {'action': 'build', 'reason': 'Configured output has no successful image receipt.'}
    changed = sorted(name for name, inputs in current['groups'].items()
                     if inputs != applied['groups'].get(name))
    if 'graph' in changed:
        return {'action': 'graph', 'changed_groups': changed,
                'reason': 'Resync and rebuild only SIS-GRAPH, then finalize image.'}
    if changed:
        return {'action': 'image', 'changed_groups': changed,
                'reason': 'Finalize image with updated session/boot files.'}
    return {'action': 'none', 'reason': 'Recorded inputs unchanged.'}


def write_json(path, value):
    path = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write('\n')
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
