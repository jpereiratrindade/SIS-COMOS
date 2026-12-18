#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare an unsigned SIS-CAVEMAN CLI candidate from one committed revision.

No installation, network access, root changes, signing or publication.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FILES = ('src/caveman.py', 'src/technical.py', 'LICENSE')
LAUNCHER = '''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import shutil
import sys

root = Path(__file__).resolve().parents[1]
if sys.argv[1:] == ['--comos-runtime']:
    print(json.dumps({
        'python': sys.version.split()[0],
        'ollama': shutil.which('ollama'),
        'llama-cli': shutil.which('llama-cli'),
        'wl-paste': shutil.which('wl-paste'),
        'wl-copy': shutil.which('wl-copy'),
        'source': str(root / 'share/sis-caveman/source.json'),
    }, indent=2))
    raise SystemExit(0)
engine = root / 'lib/sis-caveman/caveman.py'
os.execv(sys.executable, [sys.executable, '-B', str(engine), *sys.argv[1:]])
'''


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args])


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_blob(repo, revision, name):
    entry = git(repo, 'ls-tree', revision, '--', name).decode().strip()
    fields = entry.split()
    if len(fields) != 4 or fields[0] not in ('100644', '100755') or fields[1] != 'blob' or fields[3] != name:
        raise ValueError('required committed regular file missing: ' + name)
    return git(repo, 'show', revision + ':' + name)


def stage(source, revision, version, out, signer='comos-official-exp01'):
    source, out = Path(source), Path(out)
    if not re.fullmatch(r'[0-9a-f]{40}', revision):
        raise ValueError('full immutable 40-character source commit required')
    if git(source, 'rev-parse', '--verify', revision+'^{commit}').decode().strip() != revision:
        raise ValueError('source commit mismatch')
    # The store_id v1 excludes + even though manifest versions admit it.
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+-comos\.[1-9][0-9]*', version):
        raise ValueError('version must follow X.Y.Z-comos.N')
    if not re.fullmatch(r'[a-z0-9._-]{1,64}', signer):
        raise ValueError('invalid signer')
    if os.path.lexists(out):
        raise ValueError('output already exists; never overwrite a candidate')
    raw = {name: read_blob(source, revision, name) for name in FILES}
    if raw['LICENSE'] != (ROOT/'LICENSE').read_bytes():
        raise ValueError('source LICENSE must match COMOS GPL-3.0 text')
    for name in FILES[:2]:
        compile(raw[name], name, 'exec')
    if not out.parent.is_dir():
        raise ValueError('create output parent first')
    temp = Path(tempfile.mkdtemp(prefix='.caveman-stage-', dir=out.parent))
    try:
        payload = temp/'payload'
        (payload/'bin').mkdir(parents=True)
        (payload/'lib/sis-caveman').mkdir(parents=True)
        (payload/'share/sis-caveman').mkdir(parents=True)
        for name in FILES[:2]:
            (payload/'lib/sis-caveman'/Path(name).name).write_bytes(raw[name])
        (payload/'share/sis-caveman/LICENSE').write_bytes(raw['LICENSE'])
        launcher = payload/'bin/sis-caveman'
        launcher.write_text(LAUNCHER, encoding='utf-8')
        launcher.chmod(0o755)
        receipt = {
            'project': 'https://github.com/jpereiratrindade/SIS-CAVEMAN',
            'source_revision': revision, 'package_version': version,
            'license': 'GPL-3.0-only', 'source_files_sha256': {n: sha(b) for n,b in raw.items()},
            'runtime': {'required': ['Python >= 3.10 (system)'],
                        'optional': ['Ollama + installed model or llama-cli + GGUF',
                                     'wl-clipboard only for --clipboard']},
            'excluded': ['desktop GTK4', 'benchmark results', 'models', 'user data'],
        }
        (payload/'share/sis-caveman/source.json').write_text(json.dumps(receipt, indent=2)+'\n')
        meta = dict(schema='comos.pkg.manifest.v1', name='sis-caveman',
                    version=version, arch='noarch', abi='comos-abi-1', role='shared',
                    category='app', license='GPL-3.0-only', signer=signer,
                    dependencies=[], exports=['bin/sis-caveman',
                        'share/sis-caveman/LICENSE', 'share/sis-caveman/source.json'])
        (temp/'manifest.json').write_text(json.dumps(meta, indent=2)+'\n')
        # Keep the staging tree private; archive creation uses pack, not tar by hand.
        temp.rename(out)
        return {'candidate': str(out), 'state': 'UNSIGNED', **receipt}
    finally:
        if temp.exists():
            shutil.rmtree(temp)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--revision', required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--signer', default='comos-official-exp01')
    args = p.parse_args()
    try:
        print(json.dumps(stage(args.source, args.revision, args.version, args.out, args.signer), indent=2))
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        p.exit(1, 'caveman-stage: '+str(exc)+'\n')


if __name__ == '__main__':
    main()
