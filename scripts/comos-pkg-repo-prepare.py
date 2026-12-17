#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Prepare an official-repository trial bundle; keep signing key outside it."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
import pkg_manager


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--rootfs', type=Path, required=True)
    parser.add_argument('--nano-source', type=Path, default=ROOT/'build/comos-pkg-nano-src')
    args = parser.parse_args()
    out = args.output.resolve()
    keys = out.with_name(out.name+'-signing')
    if out.exists() or keys.exists(): parser.error('Preserve existing bundle and signing keys')
    out.mkdir(mode=0o755, parents=True)
    signer = 'comos-official-exp01'
    pkg_manager.keygen(signer, keys)
    keys.chmod(0o700)
    repo = out/'repo'; repo.mkdir()
    (repo/'trust').mkdir()
    shutil.copyfile(keys/(signer+'.pub.pem'), repo/'trust'/(signer+'.pub.pem'))
    meta = dict(name='nano', version='8.3.1-fc42', arch='x86_64', abi='comos-abi-1', role='shared',
                category='tool', license='GPL-3.0-or-later', signer=signer, dependencies=[], exports=['bin/nano'])
    pkg_manager.pack_package(meta, args.nano_source, keys/(signer+'.key.pem'),
                             repo/'nano-8.3.1-fc42.comos-pkg.tar', rootfs=args.rootfs)
    subprocess.run([str(ROOT/'foundation/scripts/comos-pkg-build-cdk.sh'), '0.1.0', signer,
                    str(keys/(signer+'.key.pem')), str(repo)], check=True, capture_output=True)
    pkg_manager.build_repo_index(repo, repo/'trust', expect_role='server', rootfs=args.rootfs)
    for directory, names in [('python', ['pkg_repo.py', 'pkg_manager.py', 'elf_closure.py', 'server_runtime.py']),
                             ('tools', ['comos-pkg-repo', 'comos-pkg'])]:
        (out/directory).mkdir()
        for name in names: shutil.copyfile(ROOT/'foundation'/directory/name, out/directory/name)
    shutil.copyfile(ROOT/'scripts/comos-pkg-repo-live.py', out/'tools/comos-pkg-repo-live.py')
    files = {str(p.relative_to(out)): hashlib.sha256(p.read_bytes()).hexdigest()
             for p in sorted(out.rglob('*')) if p.is_file()}
    value = dict(schema='comos.pkg.repo.bundle.v1', signer=signer,
                 public_key_sha256=files['repo/trust/'+signer+'.pub.pem'], files=files)
    (out/'bundle.json').write_text(json.dumps(value, indent=2)+'\n')
    print(json.dumps(dict(bundle=str(out), signer=signer, public_key_sha256=value['public_key_sha256'],
                          packages=2, signing_key_uploaded=False), indent=2))


if __name__ == '__main__': main()
