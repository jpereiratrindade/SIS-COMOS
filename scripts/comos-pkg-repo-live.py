#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Reversible repository trial on an installed RO COMOS. Does not survive reboot.

Run as root with an explicitly prepared bundle. Copies only hashed regular files;
keeps signing keys off the server; drops the HTTP worker to comoss. Stop restores
the prior comos_server firewall table. Root filesystem and partition tables stay RO.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import subprocess
import sys
import time
import urllib.request

RUNTIME = Path('/data/pkg-repo-runtime')
REPO = Path('/data/pkg-repo')
STATE = RUNTIME/'trial.json'


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024*1024), b''): value.update(block)
    return value.hexdigest()


def nft(rules, check=False):
    subprocess.run(['/usr/sbin/nft', *(['-c'] if check else []), '-f', '-'],
                   input=rules, text=True, check=True, capture_output=True)


def restore_rules():
    return 'destroy table inet comos_server\n'+(RUNTIME/'firewall-before.nft').read_text()


def stop():
    value = json.loads(STATE.read_text())
    pid = value['pid']
    proc = Path('/proc')/str(pid)
    if proc.exists():
        cmdline = (proc/'cmdline').read_bytes().replace(b'\x00', b' ')
        if str(RUNTIME/'tools/comos-pkg-repo').encode() not in cmdline:
            raise ValueError('PID belongs to a different process; refused')
        os.kill(pid, signal.SIGTERM)
        for _ in range(50):
            if not proc.exists(): break
            time.sleep(0.1)
    nft(restore_rules())
    value.update(state='STOPPED', reboot_persistent=False)
    STATE.write_text(json.dumps(value, indent=2)+'\n')
    print(json.dumps(value, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('start', 'stop'))
    parser.add_argument('--bundle', type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0: parser.error('Root authority required')
    if args.action == 'stop':
        stop()
        return
    if args.bundle is None: parser.error('--bundle required')
    mounts = [line.split() for line in Path('/proc/mounts').read_text().splitlines()]
    root = next(line for line in mounts if line[1] == '/')
    data = next(line for line in mounts if line[1] == '/data')
    if 'ro' not in root[3].split(',') or data[2] != 'ext4' or 'rw' not in data[3].split(','):
        raise ValueError('Read-only root and persistent ext4 /data required')
    if 'comos.mode=recovery' in Path('/proc/cmdline').read_text().split():
        raise ValueError('Never activate network services in recovery')
    if 'STATE=READY' not in Path('/run/comos/storage.state').read_text().splitlines():
        raise ValueError('Verified storage required')
    if RUNTIME.exists() or RUNTIME.is_symlink() or REPO.exists() or REPO.is_symlink():
        raise ValueError('Preserve existing runtime/repository; trial requires fresh directories')
    bundle = args.bundle.resolve()
    manifest = json.loads((bundle/'bundle.json').read_text())
    files = manifest['files']
    required = {'python/pkg_repo.py', 'python/pkg_manager.py', 'python/elf_closure.py',
                'python/server_runtime.py', 'tools/comos-pkg-repo', 'tools/comos-pkg'}
    if not required.issubset(files) or not isinstance(files, dict):
        raise ValueError('Incomplete bundle')
    for relative, expected in files.items():
        parts = Path(relative).parts
        if not parts or parts[0] not in ('python', 'tools', 'repo') or '..' in parts or Path(relative).is_absolute():
            raise ValueError('Invalid bundle path')
        source = bundle/relative
        if any((bundle.joinpath(*parts[:i])).is_symlink() for i in range(1, len(parts)+1)):
            raise ValueError('Symlink in bundle')
        if not stat.S_ISREG(source.lstat().st_mode) or digest(source) != expected:
            raise ValueError('Bundle integrity failure: '+relative)
        if relative.endswith(('.key', '.key.pem')):
            raise ValueError('Signing keys must stay off server')
    # Validation completes before copying any files into the persistent runtime.
    RUNTIME.mkdir(mode=0o755)
    REPO.mkdir(mode=0o755)
    for relative, expected in files.items():
        dest = (REPO/relative[5:]) if relative.startswith('repo/') else RUNTIME/relative
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with (bundle/relative).open('rb') as source, dest.open('xb') as out:
            for block in iter(lambda: source.read(1024*1024), b''): out.write(block)
            out.flush(); os.fsync(out.fileno())
        dest.chmod(0o644)
        if digest(dest) != expected: raise ValueError('Copied bundle changed')
    sys.path.insert(0, str(RUNTIME/'python'))
    import pkg_manager
    import server_runtime
    config = server_runtime.validate(json.loads(Path('/etc/comos/server.json').read_text()))
    config['repository'] = {'enabled': True, 'port': 8080}
    server_runtime.validate(config)
    rules = server_runtime.firewall(config)
    nft(rules, check=True)
    # Re-admit every package against the actual installed root, including GLIBC.
    index = pkg_manager.build_repo_index(REPO, REPO/'trust', expect_role='server', rootfs=Path('/'))
    if not index['packages']: raise ValueError('Empty repository refused')
    old = subprocess.check_output(['/usr/sbin/nft', '-s', 'list', 'table', 'inet', 'comos_server'], text=True)
    (RUNTIME/'firewall-before.nft').write_text(old)
    account = pwd.getpwnam('comoss')
    log = (RUNTIME/'server.log').open('ab')
    # Interpreter reads source from noexec /data. Worker has no administrative UID.
    worker = subprocess.Popen(['/usr/bin/python3', '-B', str(RUNTIME/'tools/comos-pkg-repo'),
                              '--root', str(REPO), '--bind', '0.0.0.0', '--port', '8080'],
                              stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
                              user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    log.close()
    try:
        for _ in range(50):
            if worker.poll() is not None: raise RuntimeError('Repository worker exited')
            try:
                with urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=1) as response:
                    health = json.load(response)
                if health['status'] == 'ok': break
            except OSError: time.sleep(0.1)
        else: raise RuntimeError('Repository did not become healthy')
        nft(rules)
        value = dict(schema='comos.pkg.repo.trial.v1', state='RUNNING', pid=worker.pid,
                     uid=account.pw_uid, port=8080, package_count=len(index['packages']),
                     reboot_persistent=False, root_modified=False,
                     management_cidrs=config['network']['management_cidrs'])
        STATE.write_text(json.dumps(value, indent=2)+'\n')
        (RUNTIME/'server-policy.json').write_text(json.dumps(config, indent=2)+'\n')
        print(json.dumps(value, indent=2))
    except BaseException:
        worker.terminate(); worker.wait(timeout=10)
        nft(restore_rules())
        raise


if __name__ == '__main__': main()
