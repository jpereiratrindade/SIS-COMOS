#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Actual RO COMOS QEMU repository admission, privilege, firewall and rollback trial."""
import argparse
import importlib.util
import json
from pathlib import Path
import secrets
import shlex
import shutil
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('m1_qemu', ROOT/'tests/comos/m1-qemu-verify.py')
m1 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=ROOT/'output/comos-s-physical-m1')
    args = parser.parse_args()
    if args.evidence.exists(): parser.error('Preserve evidence')
    args.evidence.mkdir(parents=True)
    code, firmware = m1.find_ovmf()
    with tempfile.TemporaryDirectory(prefix='comos-repo-qemu-') as temp:
        work = Path(temp)
        password = secrets.token_hex(12)
        disk = m1.build_test_disk(args.output.resolve(), work, str(uuid.uuid4()), str(uuid.uuid4()),
                                  password, repo_bundle=args.bundle.resolve())
        variables = work/'OVMF_VARS.fd'; shutil.copyfile(firmware, variables)
        with m1.SerialSession(m1.qemu_cmd(code, variables, disk, False), args.evidence/'serial.log', 180) as vm:
            vm.login_root(password)
            # Disposable bind-mount policy only: no mutation of sealed image or real host.
            config = json.loads((ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/server.json').read_text())
            config['network'].update(enabled=True, interface='eth0', mac='02:00:00:00:00:01',
                                      management_cidrs=['10.0.2.0/24'])
            config['ssh']['enabled'] = True
            vm.run('trial-policy', 'printf %s '+shlex.quote(json.dumps(config))+' > /run/repo-policy.json; '
                   'mount --bind /run/repo-policy.json /etc/comos/server.json; '
                   'nft -s list table inet comos_server > /run/firewall-before.nft')
            _, result = vm.run('activate-repository',
                'python3 -B /data/repo-input/tools/comos-pkg-repo-live.py start --bundle /data/repo-input')
            value = json.loads(result.strip())
            assert value['state'] == 'RUNNING' and value['uid'] == 1000, value
            vm.run('unprivileged-root-ro', 'test "$(awk \'$2=="/"{print $4}\' /proc/mounts | cut -d, -f1)" = ro; '
                   'pid=$(python3 -c \'import json;print(json.load(open("/data/pkg-repo-runtime/trial.json"))["pid"])\'); '
                   'grep -Eq "^Uid:[[:space:]]+1000[[:space:]]+1000" /proc/$pid/status; '
                   'nft list table inet comos_server | grep -q "tcp dport 8080"')
            vm.run('signed-fetch', 'PYTHONPATH=/data/pkg-repo-runtime/python python3 -c '
                   +shlex.quote('from pathlib import Path; import pkg_manager; '
                     'r=pkg_manager.fetch_remote_package("http://127.0.0.1:8080", "nano", Path("/tmp/fetched"), '
                     'Path("/data/pkg-repo/trust"), expect_role="server", rootfs=Path("/")); print(r)'))
            vm.run('rollback-trial', 'python3 -B /data/repo-input/tools/comos-pkg-repo-live.py stop; '
                   'nft -s list table inet comos_server > /run/firewall-after.nft; '
                   'cmp /run/firewall-before.nft /run/firewall-after.nft; '
                   '! netstat -lnt | grep -q ":8080 "')
            vm.send('poweroff'); vm.wait_poweroff()
    report = dict(schema='comos.pkg.repo.qemu.v1', state='PASS', root_ro=True,
                  worker_uid=1000, signed_nano_fetch=True, firewall_restored=True, physical=False)
    (args.evidence/'summary.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__': main()
