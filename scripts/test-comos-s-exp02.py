#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bounded regressions for EXP02. No image build, disk write or service activation."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    destination = args.evidence.absolute()
    if destination.exists() or destination.is_symlink():
        parser.error('Preserve existing evidence; choose a new destination')
    destination.mkdir(parents=True)
    names = ('foundation-storage', 'pkg-source', 'build-state', 'parts-build',
             'contract-engine', 'legacy-contract', 'server-runtime', 'system-generations',
             'server-provision', 'server-profile', 'elf-closure', 'part-image', 'native',
             'install-plan', 'cdk-status', 'native-sdk', 'installation', 'development-policy', 'offline-media')
    checks = [(name, ['python3', '-B', 'tests/comos/'+name+'-test.py']) for name in names]
    checks.append(('firewall-netns', ['unshare', '-Urn', 'python3', '-B', 'tests/comos/server-firewall-netns-test.py']))
    for path in (ROOT/'board/comos-s-physical/post-build.sh', ROOT/'board/comos-common/rootfs/usr/bin/comos-status'):
        checks.append((path.name+'-syntax', ['sh', '-n', str(path)]))
    summary = {'schema': 'comos.exp02.validation.v1', 'hostname': socket.gethostname(),
               'timestamp': datetime.now(timezone.utc).isoformat(), 'checks': [],
               'scope': 'source regressions on the running host; not installed COMOS acceptance',
               'not_run': ['Rust foundation unchanged', 'full Buildroot build', 'installed physical boot', 'physical COMOS operational acceptance']}
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', COMOS_TEST_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    for name, argv in checks:
        result = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True)
        output = result.stdout+result.stderr
        (destination/(name+'.log')).write_text(output)
        record = dict(name=name, exit_code=result.returncode,
                      tests=sum(map(int, re.findall(r'Ran (\d+) tests?', output))),
                      skipped=sum(map(int, re.findall(r'skipped=(\d+)', output))))
        summary['checks'].append(record)
        print(name+(': PASS' if result.returncode == 0 else ': FAIL'), flush=True)
    summary['tests'] = sum(c['tests'] for c in summary['checks'])
    summary['skipped'] = sum(c['skipped'] for c in summary['checks'])
    summary['state'] = 'failed' if any(c['exit_code'] for c in summary['checks']) else 'host-checks-passed'
    (destination/'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
    return summary['state'] == 'failed'


if __name__ == '__main__': raise SystemExit(main())
