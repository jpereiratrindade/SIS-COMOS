#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""QEMU acceptance of snapshot-derived roles, persistent repository and native CDK."""
import argparse
import importlib.util
import json
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('m1', ROOT/'tests/comos/m1-qemu-verify.py')
m1 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    if args.evidence.exists(): parser.error('Preserve evidence')
    args.evidence.mkdir(parents=True)
    code, firmware = m1.find_ovmf()
    results = []
    with tempfile.TemporaryDirectory(prefix='comos-candidate-qemu-') as tmp:
        work = Path(tmp)
        password = secrets.token_hex(12)
        disk = m1.build_test_disk(args.candidate.resolve(), work, str(uuid.uuid4()), str(uuid.uuid4()),
                                  password, repo_bundle=args.bundle.resolve(),
                                  sdk_source=ROOT/'output/qemu-x86_64-comos-s-shared/host/opt/ext-toolchain')
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
        keys = work/'known_hosts'
        hostkey = (work/'data-tree/identity/ssh/ssh_host_ed25519_key.pub').read_text().split()
        keys.write_text(f'[127.0.0.1]:{port} '+hostkey[0]+' '+hostkey[1]+'\n')
        variables = work/'OVMF_VARS.fd'; shutil.copyfile(firmware, variables)
        cmd = m1.qemu_cmd(code, variables, disk, False, allow_reboot=True)
        cmd[cmd.index('-nic')+1] = f'user,model=e1000,mac=0c:54:a5:bd:15:07,hostfwd=tcp:127.0.0.1:{port}-:22'

        def ssh(user, command, success=True):
            proc = subprocess.run(['ssh', '-oBatchMode=yes', '-oConnectTimeout=5',
                '-oStrictHostKeyChecking=yes', '-oUserKnownHostsFile='+str(keys), '-p', str(port),
                user+'@127.0.0.1', command], capture_output=True, text=True, timeout=90)
            if (proc.returncode == 0) != success:
                raise RuntimeError(f'{user}: {command}: rc={proc.returncode}\n{proc.stdout}\n{proc.stderr}')
            return proc.stdout

        with m1.SerialSession(cmd, args.evidence/'serial.log', 360) as vm:
            vm.login_root(password)
            vm.run('python-zlib-and-role-storage', 'python3 -c "import zlib; assert zlib.decompress(zlib.compress(b\'ok\')) == b\'ok\'"; '
                   'python3 -B /usr/lib/comos/server_roles.py; visudo -c')
            for _ in range(40):
                try:
                    assert ssh('admin', 'sudo -n id -u').strip() == '0'
                    break
                except (RuntimeError, AssertionError): time.sleep(0.5)
            else: raise RuntimeError('Admin SSH/sudo unavailable')
            results.append('admin SSH publickey and sudo')
            for user, uid in [('dev', 1101), ('normal', 1102), ('operator', 1001)]:
                assert ssh(user, 'id -u').strip() == str(uid)
                ssh(user, 'sudo -n id -u', success=False)
            results.append('dev normal operator denied administrative sudo')
            ssh('root', 'id', success=False)
            ssh('normal', 'ls /opt/comos-dev/users/dev/projects', success=False)
            ssh('dev', 'ls /data/admin', success=False)
            results.append('private role directories and root SSH denied')
            source = '#include <iostream>\nint main(){std::cout<<"NATIVE_ROLE_OK\\n";}\n'
            ssh('dev', 'set -eu; cd /opt/comos-dev/users/dev/projects; mkdir native-check; '
                'printf %s '+shlex.quote(source)+' > native-check/main.cpp; '
                'g++ -std=c++20 -Wall -Wextra -Werror native-check/main.cpp -o native-check/hello; '
                'native-check/hello | grep -qx NATIVE_ROLE_OK')
            cdk = json.loads(ssh('dev', 'comos-cdk status'))
            if cdk.get('capabilities', {}).get('self_hosting_ready') is not True:
                raise RuntimeError('Developer CDK not ready: '+json.dumps(cdk))
            results.append('nonroot native C++20 build execution and CDK readiness')
            ssh('dev', 'set -eu; comos-pkg init --key /data/pkg-repo/trust/comos-official-exp01.pub.pem '
                '--signer comos-official-exp01; comos-pkg install-remote http://10.0.2.15:8080 nano --activate; '
                '/opt/comos-dev/users/dev/packages/user-store/current/bin/nano --version')
            results.append('developer signed remote package install and execution')
            vm.run('persistent-service',
                'pid=$(cat /run/comos/pkg-repo.pid); '
                'grep -Eq "^Uid:[[:space:]]+1000[[:space:]]+1000" /proc/$pid/status; '
                'comos-status --json >/dev/null; logger CANDIDATE_PERSISTENCE_OK; sync')
            vm.send('reboot'); vm.login_root(password)
            vm.run('after-reboot', 'grep -q CANDIDATE_PERSISTENCE_OK /data/log/messages; '
                   '/etc/init.d/S60comos-pkg-repo status; comos-status --json >/dev/null')
            assert ssh('admin', 'sudo -n id -u').strip() == '0'
            ssh('dev', '/opt/comos-dev/users/dev/projects/native-check/hello | grep -qx NATIVE_ROLE_OK')
            ssh('dev', '/opt/comos-dev/users/dev/packages/user-store/current/bin/nano --version')
            results.append('real reboot preserves repository users logs native programs and package generation')
            vm.send('poweroff'); vm.wait_poweroff()
    value = dict(schema='comos.candidate.qemu.v1', state='PASS', checks=results,
                  physical_acceptance=False, full_os_self_rebuild=False)
    (args.evidence/'summary.json').write_text(json.dumps(value, indent=2)+'\n')
    print(json.dumps(value, indent=2))


if __name__ == '__main__': main()
