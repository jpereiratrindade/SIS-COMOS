#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""M1 end-to-end OVMF/QEMU boot, reboot, and recovery verification."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
LOGIN_RE = rb"[A-Za-z0-9._-]+ login: "
PANIC_RE = rb"Kernel panic|Oops:|BUG: unable to handle"


def find_ovmf():
    for code, vars_src in (
        (Path('/usr/share/edk2/ovmf/OVMF_CODE.fd'), Path('/usr/share/edk2/ovmf/OVMF_VARS.fd')),
        (Path('/usr/share/OVMF/OVMF_CODE.fd'), Path('/usr/share/OVMF/OVMF_VARS.fd')),
    ):
        if code.is_file() and vars_src.is_file():
            return code, vars_src
    raise FileNotFoundError('OVMF firmware files not found')


class SerialSession:
    def __init__(self, cmd, log_path: Path, timeout: int, allow_panic: bool = False):
        self.cmd = cmd
        self.log_path = log_path
        self.deadline = time.monotonic() + timeout
        self.buffer = b''
        self.proc = None
        self.log_fp = None
        self.allow_panic = allow_panic

    def __enter__(self):
        self.log_fp = self.log_path.open('wb')
        self.proc = subprocess.Popen(
            self.cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
        )
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait()
        if self.log_fp is not None:
            self.log_fp.close()

    def _read_more(self, wait_s: float):
        if self.proc.poll() is not None and not select.select([self.proc.stdout], [], [], 0)[0]:
            raise RuntimeError(f'QEMU exited unexpectedly with code {self.proc.returncode}')
        if select.select([self.proc.stdout], [], [], wait_s)[0]:
            data = os.read(self.proc.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError('QEMU closed stdout unexpectedly')
            self.log_fp.write(data)
            self.log_fp.flush()
            self.buffer += data
            if not self.allow_panic and re.search(PANIC_RE, self.buffer):
                raise RuntimeError('Kernel panic or oops detected on serial console')

    def wait_for(self, pattern: bytes):
        while time.monotonic() < self.deadline:
            m = re.search(pattern, self.buffer)
            if m:
                prefix = self.buffer[:m.start()]
                self.buffer = self.buffer[m.end():]
                return m, prefix
            self._read_more(min(0.5, max(0.05, self.deadline - time.monotonic())))
        tail = self.buffer[-1500:].decode(errors='replace')
        raise TimeoutError(f'Timed out waiting for {pattern!r}; tail:\n{tail}')

    def wait_poweroff(self):
        while time.monotonic() < self.deadline:
            if select.select([self.proc.stdout], [], [], 0.5)[0]:
                data = os.read(self.proc.stdout.fileno(), 65536)
                if not data:
                    break
                self.log_fp.write(data)
                self.log_fp.flush()
                self.buffer += data
            elif self.proc.poll() is not None:
                break
        rc = self.proc.wait(timeout=10)
        if rc != 0:
            raise RuntimeError(f'QEMU poweroff exited {rc}')

    def send(self, text: str):
        self.proc.stdin.write(text.encode() + b'\n')
        self.proc.stdin.flush()

    def login_root(self, password: str):
        self.wait_for(LOGIN_RE)
        self.send('root')
        self.wait_for(rb'Password: ')
        self.send(password)
        self.wait_for(rb'# ')
        self.send('stty -echo')
        self.wait_for(rb'# ')

    def run(self, name: str, body: str, expect_rc: int = 0) -> tuple[int, str]:
        nonce = secrets.token_hex(8)
        cmd = f"( set -e; {body} ); rc=$?; printf '\\n%s%s:%s\\n' M1_ {nonce} \"$rc\""
        self.send(cmd)
        m, output = self.wait_for(rb"(?m)^M1_" + nonce.encode() + rb":([0-9]+)\r?$")
        rc = int(m[1])
        self.wait_for(rb'# ')
        text = output.decode(errors='replace').replace('\r', '')
        if expect_rc is not None and rc != expect_rc:
            raise RuntimeError(f'Guest command {name!r} exited {rc} (expected {expect_rc}):\n{text}')
        return rc, text


def debugfs_cat(image: Path, guest_path: str) -> str:
    res = subprocess.run(
        ['debugfs', '-R', f'cat {guest_path}', str(image)],
        check=True, capture_output=True, text=True
    )
    return res.stdout


def debugfs_replace(image: Path, guest_path: str, host_file: Path, mode_oct: str):
    cmds = (
        f'rm {guest_path}\n'
        f'write {host_file} {guest_path}\n'
        f'set_inode_field {guest_path} mode 010{mode_oct}\n'
        f'set_inode_field {guest_path} uid 0\n'
        f'set_inode_field {guest_path} gid 0\n'
    )
    subprocess.run(['debugfs', '-w', str(image)], input=cmds, text=True, check=True, capture_output=True)


def build_test_disk(output_dir: Path, work_dir: Path, data_partuuid: str, data_fsuuid: str, password: str, recovery_default: bool = False, repo_bundle: Path | None = None, sdk_source: Path | None = None) -> Path:
    images = output_dir / 'images'
    host = output_dir / 'host'

    rootfs = work_dir / 'rootfs.ext2'
    shutil.copyfile(images / 'rootfs.ext2', rootfs)

    # Update profile.conf with test data partition UUIDs and set ephemeral test root password in shadow
    profile_orig = debugfs_cat(rootfs, '/etc/comos/profile.conf')
    profile_lines = []
    for line in profile_orig.splitlines():
        if line.startswith('COMOS_DATA_PARTUUID='):
            profile_lines.append(f'COMOS_DATA_PARTUUID={data_partuuid}')
        elif line.startswith('COMOS_DATA_FS_UUID='):
            profile_lines.append(f'COMOS_DATA_FS_UUID={data_fsuuid}')
        else:
            profile_lines.append(line)
    profile_file = work_dir / 'profile.conf'
    profile_file.write_text('\n'.join(profile_lines) + '\n')
    debugfs_replace(rootfs, '/etc/comos/profile.conf', profile_file, '0644')

    pw_hash = subprocess.run(
        ['openssl', 'passwd', '-6', '-stdin'],
        input=password + '\n', text=True, capture_output=True, check=True
    ).stdout.strip()
    shadow_orig = debugfs_cat(rootfs, '/etc/shadow')
    shadow_lines = []
    for line in shadow_orig.splitlines():
        if line.startswith('root:'):
            parts = line.split(':')
            parts[1] = pw_hash
            shadow_lines.append(':'.join(parts))
        else:
            shadow_lines.append(line)
    shadow_file = work_dir / 'shadow'
    shadow_file.write_text('\n'.join(shadow_lines) + '\n')
    debugfs_replace(rootfs, '/etc/shadow', shadow_file, '0600')

    # Build COMOS_S_DATA ext4 partition (128 MiB)
    data_tree = work_dir / 'data-tree'
    data_tree.mkdir(mode=0o755)
    (data_tree / '.comos-s-layout').write_text('COMOS_S_DATA_V1\n')
    (data_tree / 'identity').mkdir(mode=0o755)
    (data_tree / 'server').mkdir(mode=0o700)
    (data_tree / 'operator').mkdir(mode=0o700)
    (data_tree / 'jobs').mkdir(mode=0o700)
    (data_tree / 'state').mkdir(mode=0o700)
    (data_tree / 'state/system-generations').mkdir(mode=0o700)
    if repo_bundle is not None:
        shutil.copytree(repo_bundle, data_tree / 'repo-input')
        if sdk_source is not None:
            shutil.copytree(repo_bundle / 'repo', data_tree / 'pkg-repo')
    if sdk_source is not None:
        (data_tree / 'identity/ssh').mkdir(mode=0o700)
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f',
                        str(data_tree / 'identity/ssh/ssh_host_ed25519_key')], check=True)

    data_img = work_dir / 'comos-s-data.ext4'
    with data_img.open('xb') as fp:
        fp.truncate(128 * 1024 * 1024)
    fakeroot = shutil.which('fakeroot', path=f"{host / 'bin'}:{os.environ.get('PATH', '')}")
    mkfs_ext4 = shutil.which('mkfs.ext4', path=f"{host / 'sbin'}:/sbin:/usr/sbin:/bin:/usr/bin")
    prep_script = (
        'set -eu\n'
        'chown -R 0:0 "$1"\n'
        'chmod 0755 "$1" "$1/identity"\n'
        'chmod 0644 "$1/.comos-s-layout"\n'
        'chown 1000:1000 "$1/server"\n'
        'chown 1001:1001 "$1/operator"\n'
        'chown 1002:1002 "$1/jobs"\n'
        'chmod 0700 "$1/server" "$1/operator" "$1/jobs" "$1/state" "$1/state/system-generations"\n'
        '"$3" -q -F -m 0 -L COMOS_S_DATA -U "$4" -d "$1" "$2"\n'
    )
    subprocess.run(
        [fakeroot, '--', 'sh', '-c', prep_script, 'sh', str(data_tree), str(data_img), mkfs_ext4, data_fsuuid],
        check=True
    )

    dev_partition = ''
    if sdk_source is not None:
        import importlib.util
        spec = importlib.util.spec_from_file_location('native_sdk', ROOT/'scripts/comos-s-native-sdk.py')
        sdk = importlib.util.module_from_spec(spec); spec.loader.exec_module(sdk)
        dev_tree = work_dir/'dev-tree'; dev_tree.mkdir()
        (dev_tree/'.comos-dev-layout').write_text('COMOS_DEV_AREA_V1\n')
        for name in ('projects', 'packages'): (dev_tree/name).mkdir(mode=0o700)
        sdk.prepare(sdk_source, dev_tree/'toolchains')
        dev_partuuid, dev_fsuuid = str(uuid.uuid4()), str(uuid.uuid4())
        dev_conf = work_dir/'devarea.conf'
        dev_conf.write_text('COMOS_DEV_MODE=partuuid-explicit\nCOMOS_DEV_DEVICE=\n'
                            f'COMOS_DEV_PARTUUID={dev_partuuid}\nCOMOS_DEV_FS_UUID={dev_fsuuid}\n'
                            'COMOS_DEV_UID=1001\nCOMOS_DEV_GID=1001\n')
        debugfs_replace(rootfs, '/etc/comos/devarea.conf', dev_conf, '0644')
        dev_img = work_dir/'comos-s-dev.ext4'
        with dev_img.open('xb') as stream: stream.truncate(1024*1024*1024)
        subprocess.run([fakeroot, '--', 'sh', '-c',
                        'set -eu\nchown -R 0:0 "$1"\nchmod 0755 "$1"\n'
                        'chown 1001:1001 "$1/projects" "$1/packages"\n'
                        '"$3" -q -F -m 0 -L COMOS_DEV -U "$4" -d "$1" "$2"\n',
                        'sh', str(dev_tree), str(dev_img), mkfs_ext4, dev_fsuuid], check=True)
        dev_partition = f'''  partition development {{
    image = "comos-s-dev.ext4"
    partition-type-uuid = 0fc63daf-8483-4772-8e79-3d69d8477de4
    partition-uuid = {dev_partuuid}
  }}
'''

    # Build ESP with configurable GRUB default (0 = normal, 1 = recovery)
    efi_stage = work_dir / 'efi-stage'
    (efi_stage / 'EFI/BOOT').mkdir(parents=True)
    shutil.copyfile(images / 'efi-part/EFI/BOOT/bootx64.efi', efi_stage / 'EFI/BOOT/bootx64.efi')
    grub_txt = (ROOT / 'board/comos-s-physical/grub.cfg').read_text()
    if recovery_default:
        grub_txt = grub_txt.replace('set default=0', 'set default=1', 1)
    grub_txt = grub_txt.replace('set timeout=5', 'set timeout=1', 1)
    (efi_stage / 'EFI/BOOT/grub.cfg').write_text(grub_txt)
    shutil.copyfile(images / 'bzImage', work_dir / 'bzImage')

    genimage_cfg = work_dir / 'genimage.cfg'
    genimage_cfg.write_text(f'''image comos-s-esp.vfat {{
  vfat {{
    label = "COMOS_ESP"
    file EFI {{ image = "efi-stage/EFI" }}
    file bzImage {{ image = "bzImage" }}
  }}
  size = 64M
}}
image m1-test-disk.img {{
  hdimage {{ partition-table-type = "gpt" }}
  partition esp {{
    image = "comos-s-esp.vfat"
    partition-type-uuid = U
    offset = 1M
  }}
  partition root {{
    image = "rootfs.ext2"
    partition-type-uuid = 44479540-f297-41b2-9af7-d131d5f0458a
    partition-uuid = 8a0c940c-06d2-46eb-9fa1-0fc905c04e01
  }}
  partition data {{
    image = "comos-s-data.ext4"
    partition-type-uuid = 0fc63daf-8483-4772-8e79-3d69d8477de4
    partition-uuid = {data_partuuid}
  }}
{dev_partition}
}}
''')
    gen_tmp = work_dir / 'genimage-tmp'
    gen_root = work_dir / 'genimage-root'
    gen_root.mkdir()
    env = dict(os.environ, PATH=f"{host / 'bin'}:{host / 'sbin'}:{os.environ.get('PATH', '')}")
    subprocess.run(
        [
            str(host / 'bin/genimage'),
            '--rootpath', str(gen_root),
            '--tmppath', str(gen_tmp),
            '--inputpath', str(work_dir),
            '--outputpath', str(work_dir),
            '--config', str(genimage_cfg),
        ],
        env=env, check=True, capture_output=True, text=True
    )
    return work_dir / 'm1-test-disk.img'


def set_esp_grub_default(output_dir: Path, work_dir: Path, disk_img: Path, default_idx: int):
    # Update grub.cfg inside ESP partition (offset 1 MiB, size 64 MiB) via mcopy @@1M
    host = output_dir / 'host'
    grub_file = work_dir / 'grub-switch.cfg'
    grub_txt = (ROOT / 'board/comos-s-physical/grub.cfg').read_text()
    grub_txt = grub_txt.replace('set default=0', f'set default={default_idx}', 1)
    grub_txt = grub_txt.replace('set timeout=5', 'set timeout=1', 1)
    grub_file.write_text(grub_txt)
    mcopy = str(host / 'bin/mcopy')
    subprocess.run(
        [mcopy, '-o', '-i', f'{disk_img}@@1048576', str(grub_file), '::/EFI/BOOT/grub.cfg'],
        check=True
    )


def qemu_cmd(ovmf_code: Path, ovmf_vars: Path, disk: Path, snapshot: bool, allow_reboot: bool = False) -> list[str]:
    accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
    drive = f'if=virtio,format=raw,file={disk}'
    if snapshot:
        drive += ',snapshot=on'
    cmd = [
        'qemu-system-x86_64',
        '-machine', 'q35',
        '-accel', accel,
        '-m', '2048',
        '-smp', '2',
        '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf_code}',
        '-drive', f'if=pflash,format=raw,file={ovmf_vars}',
        '-drive', drive,
        '-nic', 'none',
        '-display', 'none',
        '-monitor', 'none',
        '-serial', 'stdio',
    ]
    if not allow_reboot:
        cmd.append('-no-reboot')
    return cmd


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'output/comos-s-physical-m1')
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()

    output_dir = args.output.resolve()
    evidence = args.evidence.resolve()
    if evidence.exists():
        parser.error('Choose a fresh --evidence directory')
    evidence.mkdir(parents=True)

    ovmf_code, ovmf_vars = find_ovmf()
    raw_img = output_dir / 'images/comos-s-disk.img'
    if not raw_img.is_file():
        raise FileNotFoundError(f'Missing built image: {raw_img}')

    report = {'schema': 'comos.m1.qemu.v1', 'boots': {}}

    with tempfile.TemporaryDirectory(prefix='comos-m1-qemu-') as tmp:
        work = Path(tmp)
        vars_copy = work / 'OVMF_VARS.fd'

        # Boot 0: untouched production image reaches login cleanly (-snapshot)
        shutil.copyfile(ovmf_vars, vars_copy)
        with SerialSession(qemu_cmd(ovmf_code, vars_copy, raw_img, snapshot=True), evidence / 'boot0-untouched.log', args.timeout) as vm:
            vm.wait_for(LOGIN_RE)
        report['boots']['untouched_snapshot'] = 'PASS'

        # Compose disposable 3-partition test disk (ESP + rootfs + COMOS_S_DATA)
        data_partuuid = str(uuid.uuid4())
        data_fsuuid = str(uuid.uuid4())
        test_pw = secrets.token_hex(12)
        test_disk = build_test_disk(output_dir, work, data_partuuid, data_fsuuid, test_pw)
        persist_nonce = f'm1-persist-{secrets.token_hex(6)}'

        # Boot 1 & 2: Normal mode checks + persistence write + live guest reboot + post-reboot verification
        shutil.copyfile(ovmf_vars, vars_copy)
        with SerialSession(
            qemu_cmd(ovmf_code, vars_copy, test_disk, snapshot=False, allow_reboot=True),
            evidence / 'boot1-normal-reboot.log',
            args.timeout * 2,
        ) as vm:
            vm.login_root(test_pw)
            vm.run('python3-zlib', 'python3 -c "import zlib; assert zlib.decompress(zlib.compress(b\'comos\')) == b\'comos\'"')
            vm.run(
                'terminfo',
                'for f in l/linux v/vt100 x/xterm x/xterm-256color t/tmux t/tmux-256color; do test -f "/usr/share/terminfo/$f"; done; '
                'TERM=xterm-256color tput cols >/dev/null; infocmp tmux >/dev/null'
            )
            vm.run(
                'br-abnt2-keymap',
                'test -f /usr/share/keymaps/br-abnt2.bmap; '
                'test -f /usr/share/keymaps/i386/qwerty/br-abnt2.map.gz; '
                '/etc/init.d/S05keymap start; '
                'test "$(dumpkmap | wc -c)" -gt 100; '
                'loadkmap < /usr/share/keymaps/br-abnt2.bmap'
            )
            vm.run(
                'vfat-esp-mount',
                'mkdir -p /run/esp && mount -t vfat /dev/vda1 /run/esp && '
                'test -f /run/esp/EFI/BOOT/bootx64.efi && test -f /run/esp/bzImage && '
                'umount /run/esp'
            )
            vm.run(
                'chrony-running',
                '/etc/init.d/S49chronyd status && chronyc tracking && chronyc sources'
            )
            vm.run(
                'persistent-logs-write',
                f'grep -qx STATE=READY /run/comos/storage.state; '
                f'awk \'$2=="/data"{{print $3, $4}}\' /proc/mounts | grep -q "ext4 .*noexec"; '
                f'awk \'$2=="/var/log"{{print $3, $4}}\' /proc/mounts | grep -q "ext4 .*noexec"; '
                f'logger "{persist_nonce}"; sync; '
                f'grep -F "{persist_nonce}" /data/log/messages >/dev/null; '
                f'grep -F "{persist_nonce}" /var/log/messages >/dev/null'
            )
            _, obs_out = vm.run('comos-observe-healthy', 'comos-observe --json')
            obs_json = json.loads(obs_out.strip())
            assert obs_json['healthy'] is True, obs_json
            assert obs_json['mounts']['var_log']['mode'] == 'persistent', obs_json
            assert obs_json['services']['chronyd']['state'] == 'running', obs_json

            _, st_out = vm.run('comos-status-json-healthy', 'comos-status --json')
            assert json.loads(st_out.strip())['healthy'] is True

            vm.run('comos-status-human', 'comos-status >/dev/null')

            # Degraded checks: stop chronyd -> exit 1; require-ntp-sync offline -> exit 1; restart -> exit 0
            vm.run('stop-chronyd', '/etc/init.d/S49chronyd stop')
            _, deg_obs = vm.run('comos-observe-degraded', 'comos-observe --json', expect_rc=1)
            deg_json = json.loads(deg_obs.strip())
            assert deg_json['healthy'] is False, deg_json
            assert deg_json['services']['chronyd']['state'] in ('not-recorded', 'not-running'), deg_json
            assert any(issue.startswith('service:chronyd:') for issue in deg_json['issues']), deg_json
            vm.run('comos-status-degraded', 'comos-status --json >/dev/null', expect_rc=1)
            vm.run('restart-chronyd', '/etc/init.d/S49chronyd start')
            vm.run('comos-observe-recovered', 'comos-observe --json >/dev/null', expect_rc=0)
            vm.run('comos-observe-strict-ntp-offline', 'comos-observe --json --require-ntp-sync >/dev/null', expect_rc=1)

            # Real guest reboot (runs rcK -> S49chronyd stop -> S36comos-log stop -> S35comos-data stop -> OVMF reboot)
            vm.send('reboot')
            vm.login_root(test_pw)
            vm.run(
                'persistent-logs-after-reboot',
                f'awk \'$2=="/var/log"{{print $3, $4}}\' /proc/mounts | grep -q "ext4 .*noexec"; '
                f'grep -F "{persist_nonce}" /data/log/messages >/dev/null; '
                f'grep -F "{persist_nonce}" /var/log/messages >/dev/null; '
                f'/etc/init.d/S49chronyd status >/dev/null; '
                f'comos-status --json >/dev/null'
            )
            vm.send('poweroff')
            vm.wait_poweroff()
        report['boots']['normal_boot1'] = 'PASS'
        report['boots']['reboot_persistence'] = 'PASS'

        # Boot 3: Switch GRUB default=1 (comos.mode=recovery) and verify fallback
        set_esp_grub_default(output_dir, work, test_disk, 1)
        shutil.copyfile(ovmf_vars, vars_copy)
        with SerialSession(qemu_cmd(ovmf_code, vars_copy, test_disk, snapshot=False), evidence / 'boot3-recovery.log', args.timeout) as vm:
            vm.login_root(test_pw)
            _, rec_obs = vm.run(
                'recovery-mode-checks',
                'grep -qw "comos.mode=recovery" /proc/cmdline; '
                'grep -qx "STATE=UNAVAILABLE" /run/comos/storage.state; '
                'grep -qx "CAUSE=recovery" /run/comos/storage.state; '
                '! mountpoint -q /data; '
                'test "$(awk \'$2=="/var/log"{print $3}\' /proc/mounts)" = "tmpfs"; '
                'logger "m1-recovery-volatile"; '
                'grep -F "m1-recovery-volatile" /var/log/messages >/dev/null; '
                '/etc/init.d/S49chronyd status | grep -q "disabled (recovery)"; '
                'comos-observe --json'
            )
            rec_json = json.loads(rec_obs.strip().splitlines()[-1])
            assert rec_json['mode'] == 'recovery' and rec_json['healthy'] is True, rec_json
            vm.send('poweroff')
            vm.wait_poweroff()
        report['boots']['recovery_fallback'] = 'PASS'

    report['state'] = 'PASS'
    (evidence / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
