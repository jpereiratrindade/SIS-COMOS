#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Copy the explicitly pinned USB kernel into the new build output, file-only."""
import hashlib
import json
from pathlib import Path
import shutil
import sys
ROOT = Path(__file__).resolve().parents[1]


def main():
    output = Path(sys.argv[1]).absolute()
    if output.parent != ROOT/'output' or output.is_symlink() or output.resolve() != output:
        raise ValueError('Dedicated workspace output required')
    inputs = ROOT/'build/comos-s-exp02-inputs'
    context = json.loads((inputs/'context.json').read_text())
    expected = '6634eb28a413484868fbb37a74578e523df85ea0362c7380c3c7136aa57b1068'
    source = inputs/'bzImage'
    with source.open('rb') as stream: actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if source.is_symlink() or actual != expected or context['kernel_sha256'] != expected:
        raise ValueError('Pinned USB kernel integrity mismatch')
    destination = output/'images/bzImage'
    if destination.is_symlink(): raise ValueError('Preserve symlinked kernel destination')
    if destination.exists():
        with destination.open('rb') as stream: existing = hashlib.file_digest(stream, 'sha256').hexdigest()
        if existing != expected: raise ValueError('Preserve different existing kernel')
        print('Existing pinned kernel verified; no overwrite or reconstruction.')
        return
    destination.parent.mkdir(exist_ok=True, parents=True)
    shutil.copyfile(source, destination)
    print('Pinned USB kernel imported; no kernel reconstruction or runtime acceptance.')


if __name__ == '__main__':
    try: main()
    except (OSError, ValueError, KeyError) as exc: sys.exit('REFUSED: '+str(exc))
