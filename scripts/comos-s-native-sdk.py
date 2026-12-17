#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare a relocatable x86_64 native SDK directory. No installation or activation.

Input is the Bootlin GCC 14.3 SDK already used by the COMOS-S image. Preserve the
compiler's complete sysroot (headers, startup objects, archives) outside target
finalization, which otherwise removes development files. Runtime tests remain
mandatory; this preparation does not establish ABI or self-hosting acceptance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat

PREFIX = 'x86_64-buildroot-linux-gnu-'
TOOLS = {'cc': 'gcc', 'gcc': 'gcc', 'c++': 'g++', 'g++': 'g++', 'cpp': 'cpp',
         'ar': 'ar', 'as': 'as', 'ld': 'ld', 'nm': 'nm', 'ranlib': 'ranlib',
         'readelf': 'readelf', 'strip': 'strip', 'objcopy': 'objcopy', 'objdump': 'objdump'}


def inventory(source):
    entries = {}
    for path in sorted(source.rglob('*')):
        mode = path.lstat().st_mode
        name = str(path.relative_to(source))
        if stat.S_ISLNK(mode):
            if not path.resolve().is_relative_to(source):
                raise ValueError('SDK symlink escapes source: '+name)
            entries[name] = {'link': str(path.readlink())}
        elif stat.S_ISREG(mode):
            if mode & 0o6000:
                raise ValueError('Privileged SDK file refused: '+name)
            with path.open('rb') as stream:
                entries[name] = {'sha256': hashlib.file_digest(stream, 'sha256').hexdigest(),
                                 'mode': stat.S_IMODE(mode)}
        elif not stat.S_ISDIR(mode):
            raise ValueError('Special SDK file refused: '+name)
    return entries


def prepare(source, destination):
    source = Path(source).resolve()
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink() or destination.resolve() != destination or destination.is_relative_to(source):
        raise ValueError('Use a new destination outside the source SDK, with no symlink parents')
    readme = (source/'README.txt').read_text()
    if not readme.startswith('x86-64--glibc--stable-2025.08-1\n'):
        raise ValueError('Only the qualified COMOS-S Bootlin SDK is supported')
    for suffix in ('gcc', 'g++', 'ar', 'as', 'ld'):
        if not (source/'bin'/(PREFIX+suffix)).is_file():
            raise ValueError('Incomplete source SDK: '+suffix)
    entries = inventory(source)
    source_digest = hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()
    destination.mkdir(mode=0o755, parents=True)
    try:
        sdk = destination/'sdk'
        shutil.copytree(source, sdk, symlinks=True)
        normalized = []
        for path in (sdk/'bin').iterdir():
            if path.is_symlink() and str(path.readlink()) == 'toolchain-wrapper':
                actual = path.with_name(path.name+'.br_real')
                if not actual.is_file():
                    raise ValueError('Missing real compiler behind Buildroot wrapper: '+path.name)
                path.unlink(); path.symlink_to(actual.name)
                normalized.append(path.name)
        wrappers = destination/'bin'; wrappers.mkdir(mode=0o755)
        for name, suffix in TOOLS.items():
            path = wrappers/name
            path.write_text('#!/bin/sh\nset -eu\n'
                            'SDK_BASE=$(CDPATH= cd -- "$(dirname -- "$0")/../sdk" && pwd)\n'
                            'export LD_LIBRARY_PATH="$SDK_BASE/lib"\n'
                            'exec "$SDK_BASE/bin/'+PREFIX+suffix+'" "$@"\n')
            path.chmod(0o755)
        if inventory(source) != entries:
            raise ValueError('Source SDK changed during preparation')
        manifest = {'schema': 'comos.native.sdk.v1', 'state': 'PREPARED_ONLY',
                    'upstream': 'Bootlin x86-64--glibc--stable-2025.08-1',
                    'source_tree_sha256': source_digest, 'source_entries': entries,
                    'normalized_compiler_wrappers': sorted(normalized),
                    'payload_entries': inventory(destination),
                    'installed': False, 'target_compilation_accepted': False}
        (destination/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
        return source_digest
    except BaseException:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--destination', type=Path, required=True)
    args = parser.parse_args()
    try:
        digest = prepare(args.source, args.destination)
        print(json.dumps({'state': 'PREPARED_ONLY', 'source_tree_sha256': digest,
                          'destination': str(args.destination), 'installed': False}))
    except (OSError, ValueError) as exc:
        parser.exit(1, 'REFUSED: '+str(exc)+'\n')


if __name__ == '__main__': main()
