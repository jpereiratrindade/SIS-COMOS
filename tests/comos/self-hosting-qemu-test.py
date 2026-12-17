#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Automated QEMU self-hosting test for SIS-COMOS.

Supports two modes:
  1. --image <disk.img>: OVMF/KVM boot of a full comos_s_development disk image
     (with make, cmake, python3 zlib, and updated comos-cdk), running the full
     in-guest C++20 CMake+Make+CTest -> comos-pkg pack -> verify -> install
     --activate -> execute flow as a non-root dev user.
  2. Default (--qemu-shared): boots output/qemu-x86_64-comos-s-shared/images/
     with snapshot=on and a freshly built disposable dev.ext4 containing the
     Bootlin GCC 14.3.0 SDK in /opt/comos-dev/toolchains, verifies mounts and
     non-root UID 1000 native C++20 compilation + comos-pkg keygen/init inside
     QEMU (and reports honestly when make/cmake/zlib are absent from the frozen
     a24c5f8 base image; fails if --require-full is specified).
"""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOGIN_RE = rb"[A-Za-z0-9._-]+ login: "
PANIC_RE = rb"Kernel panic|Oops:|BUG: unable to handle"


def sha256_file(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _default_sdk_source() -> Path:
    for cand in (
        ROOT / 'output/qemu-x86_64-comos-s-shared/host/opt/ext-toolchain',
        ROOT / 'output/comos-s-usb-test-exp01/host/opt/ext-toolchain',
    ):
        if (cand / 'README.txt').is_file():
            return cand
    raise FileNotFoundError('Bootlin ext-toolchain not found under output/*')


def _find_ovmf() -> tuple[Path, Path]:
    for code, vars_src in (
        (Path('/usr/share/edk2/ovmf/OVMF_CODE.fd'), Path('/usr/share/edk2/ovmf/OVMF_VARS.fd')),
        (Path('/usr/share/OVMF/OVMF_CODE.fd'), Path('/usr/share/OVMF/OVMF_VARS.fd')),
    ):
        if code.is_file() and vars_src.is_file():
            return code, vars_src
    raise FileNotFoundError('OVMF firmware files not found')


def _load_native_sdk():
    spec = importlib.util.spec_from_file_location('comos_native_sdk', ROOT / 'scripts/comos-s-native-sdk.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_disposable_dev_ext4(sdk_source: Path, dest_img: Path, work_dir: Path) -> str:
    native_sdk = _load_native_sdk()
    stage = work_dir / 'dev_stage'
    stage.mkdir(mode=0o755)
    (stage / '.comos-dev-layout').write_text('COMOS_DEV_AREA_V1\n', encoding='ascii')
    (stage / 'projects').mkdir(mode=0o700)
    (stage / 'packages').mkdir(mode=0o700)
    sdk_digest = native_sdk.prepare(sdk_source, stage / 'toolchains')

    host_sbin = ROOT / 'output/qemu-x86_64-comos-s-shared/host/sbin'
    host_bin = ROOT / 'output/qemu-x86_64-comos-s-shared/host/bin'
    mke2fs = shutil.which('mke2fs', path=f"{host_sbin}:{os.environ.get('PATH', '/sbin:/usr/sbin:/bin:/usr/bin')}")
    fakeroot = shutil.which('fakeroot', path=f"{host_bin}:{os.environ.get('PATH', '/usr/bin:/bin')}")
    if not mke2fs or not fakeroot:
        raise RuntimeError('mke2fs and fakeroot are required to build disposable dev.ext4')

    script = (
        'set -eu\n'
        'chown 0:0 "$1"\n'
        'chmod 0755 "$1"\n'
        'chown 0:0 "$1/.comos-dev-layout"\n'
        'chmod 0644 "$1/.comos-dev-layout"\n'
        'chown -R 0:0 "$1/toolchains"\n'
        'chmod 0755 "$1/toolchains"\n'
        'chown 1000:1000 "$1/projects" "$1/packages"\n'
        'chmod 0700 "$1/projects" "$1/packages"\n'
        '"$3" -q -t ext4 -L COMOS_DEV -d "$1" "$2" 768M\n'
    )
    subprocess.run([fakeroot, '--', 'sh', '-c', script, 'sh', str(stage), str(dest_img), mke2fs], check=True)
    return sdk_digest


class SerialGuestSession:
    def __init__(self, cmd: list[str], log_path: Path, timeout: int):
        self.cmd = cmd
        self.log_path = log_path
        self.deadline = time.monotonic() + timeout
        self.buffer = b''
        self.transcript = b''
        self.allow_login = True
        self.proc = None
        self.log_fp = None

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
            if self.proc.stdin:
                self.proc.stdin.close()
            if self.proc.stdout:
                self.proc.stdout.close()
        if self.log_fp is not None:
            self.log_fp.close()

    def _read_more(self, timeout: float):
        if select.select([self.proc.stdout], [], [], timeout)[0]:
            data = os.read(self.proc.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError('QEMU exited before expected console state')
            self.log_fp.write(data)
            self.log_fp.flush()
            self.buffer += data
            self.transcript += data
        if re.search(PANIC_RE, self.buffer):
            raise RuntimeError('Kernel panic / Oops observed on guest console')
        if not self.allow_login and re.search(LOGIN_RE, self.buffer):
            raise RuntimeError('Unexpected login prompt respawn during active session')

    def wait_for(self, pattern: bytes):
        while time.monotonic() < self.deadline:
            match = re.search(pattern, self.buffer)
            if match:
                prefix = self.buffer[:match.start()]
                self.buffer = self.buffer[match.end():]
                return match, prefix
            self._read_more(min(1.0, max(0.05, self.deadline - time.monotonic())))
        raise TimeoutError(f'Timed out waiting for console pattern {pattern!r}')

    def send(self, line: str):
        self.proc.stdin.write(line.encode('utf-8') + b'\n')
        self.proc.stdin.flush()

    def run_cmd(self, name: str, body: str, check: bool = True) -> tuple[int, str]:
        # Full nonce marker is split across printf format args so serial echo
        # cannot satisfy the regex before the command actually executes.
        nonce = secrets.token_hex(8)
        self.send("{\n" + body.rstrip() + "\n}\nrc=$?; printf '\\n%s%s:%s\\n' COMOS_SH_ " + nonce + ' "$rc"')
        match, output = self.wait_for(rb"(?m)^COMOS_SH_" + nonce.encode('ascii') + rb":([0-9]+)\r?$")
        rc = int(match.group(1).decode('ascii'))
        text = output.decode('utf-8', errors='replace').replace('\r', '')
        if check and rc != 0:
            raise RuntimeError(f'Guest command {name!r} failed (rc={rc}): {text}')
        return rc, text


def _exercise_in_guest(sess: SerialGuestSession, *, login_user: str, login_password: str | None,
                       dev_user: str | None, require_full: bool) -> dict:
    sess.wait_for(LOGIN_RE)
    sess.allow_login = False
    sess.send(login_user)
    if login_password is not None:
        sess.wait_for(rb"Password: ")
        sess.send(login_password)
    sess.wait_for(rb"(?m)^.*[#\$] ")
    sess.send('stty -echo')
    sess.wait_for(rb"[#\$] ")

    # Verify mount invariants first (from login shell, read-only inspection).
    _, mounts_out = sess.run_cmd('mounts', 'cat /proc/mounts')
    dev_mount = re.search(r"(?m)^\S+ /opt/comos-dev ext4 (\S+) ", mounts_out)
    data_mount = re.search(r"(?m)^\S+ /data ext4 (\S+) ", mounts_out)
    if not dev_mount or 'rw' not in dev_mount.group(1).split(',') or 'noexec' in dev_mount.group(1).split(','):
        raise RuntimeError(f'/opt/comos-dev is not mounted rw+exec: {mounts_out}')
    if not data_mount or 'noexec' not in data_mount.group(1).split(','):
        raise RuntimeError(f'/data is not mounted noexec: {mounts_out}')

    # Pick/switch to non-root dev user before any build or comos-pkg operation.
    if login_user == 'root':
        candidates = [dev_user] if dev_user else ['dev', 'operator', 'comoss']
        chosen = None
        for cand in candidates:
            rc, _ = sess.run_cmd(f'check-user-{cand}', f'id -u {cand} >/dev/null 2>&1', check=False)
            if rc == 0:
                chosen = cand
                break
        if chosen is None:
            raise RuntimeError('No non-root dev user found inside guest')
        sess.send(f'su -s /bin/sh {chosen}')
        sess.wait_for(rb"[#\$] ")
        sess.send('stty -echo')
        sess.wait_for(rb"[#\$] ")
        active_user = chosen
    else:
        active_user = login_user

    _, uid_out = sess.run_cmd('verify-non-root', 'id -u')
    uid_matches = re.findall(r"\b(\d+)\b", uid_out)
    if not uid_matches:
        raise RuntimeError(f'Unexpected id -u output: {uid_out!r}')
    uid = int(uid_matches[-1])
    if uid == 0:
        raise RuntimeError('Self-hosting build/pkg operations must not run as UID 0')

    # Probe guest capabilities genuinely.
    has_make = sess.run_cmd('probe-make', 'command -v make >/dev/null 2>&1', check=False)[0] == 0
    has_cmake = sess.run_cmd('probe-cmake', 'command -v cmake >/dev/null 2>&1', check=False)[0] == 0
    has_zlib = sess.run_cmd('probe-zlib', 'python3 -c "import zlib" >/dev/null 2>&1', check=False)[0] == 0
    full_capable = has_make and has_cmake and has_zlib
    if require_full and not full_capable:
        raise RuntimeError(
            f'Full in-guest self-hosting required but guest lacks tools: make={has_make}, cmake={has_cmake}, zlib={has_zlib}'
        )

    # Check comos-cdk status genuinely (never fabricate self_hosting_ready).
    _, cdk_raw = sess.run_cmd('cdk-status', 'comos-cdk status')
    cdk_json, _ = json.JSONDecoder().raw_decode(cdk_raw[cdk_raw.find('{'):])
    if not cdk_json['capabilities']['c_cpp_native']:
        raise RuntimeError(f'Guest comos-cdk did not detect Bootlin C/C++ toolchain: {cdk_json}')

    if full_capable:
        if not cdk_json['writable'] or not cdk_json['executable']:
            raise RuntimeError(f'Guest comos-cdk workspace not writable/executable: {cdk_json}')
        if not cdk_json['capabilities']['self_hosting_ready']:
            raise RuntimeError(f'Guest comos-cdk self_hosting_ready expected True when make+cmake+zlib present: {cdk_json}')

        # Full native C++20 CMake+Make+CTest -> comos-pkg pack -> verify -> install --activate -> exec.
        build_script = (
            "sh -eu <<'__COMOS_SCRIPT__'\n"
            'export PATH=/opt/comos-dev/toolchains/bin:/usr/bin:/bin\n'
            'export TMPDIR=/opt/comos-dev/projects/.tmp\n'
            'mkdir -p "$TMPDIR"\n'
            'PROJ=/opt/comos-dev/projects/sh-hello\n'
            'rm -rf "$PROJ"\n'
            'mkdir -p "$PROJ/src" "$PROJ/stage/bin"\n'
            'cat > "$PROJ/CMakeLists.txt" <<\'EOF\'\n'
            'cmake_minimum_required(VERSION 3.16)\n'
            'project(sh_hello LANGUAGES CXX)\n'
            'set(CMAKE_CXX_STANDARD 20)\n'
            'set(CMAKE_CXX_STANDARD_REQUIRED ON)\n'
            'add_executable(sh-hello src/main.cpp)\n'
            'enable_testing()\n'
            'add_test(NAME sh-hello-smoke COMMAND sh-hello --ctest)\n'
            'EOF\n'
            'cat > "$PROJ/src/main.cpp" <<\'EOF\'\n'
            '#include <iostream>\n'
            '#include <string_view>\n'
            'int main(int argc, char** argv) {\n'
            '    std::string_view arg = argc > 1 ? argv[1] : "run";\n'
            '    std::cout << "QEMU_SELF_HOST_OK arg=" << arg << "\\n";\n'
            '    return 0;\n'
            '}\n'
            'EOF\n'
            'cmake -S "$PROJ" -B "$PROJ/build" -DCMAKE_BUILD_TYPE=Release '
            '-DCMAKE_C_COMPILER=/opt/comos-dev/toolchains/bin/gcc '
            '-DCMAKE_CXX_COMPILER=/opt/comos-dev/toolchains/bin/g++\n'
            'cmake --build "$PROJ/build" --parallel 2\n'
            'ctest --test-dir "$PROJ/build" --output-on-failure\n'
            'cp "$PROJ/build/sh-hello" "$PROJ/stage/bin/sh-hello"\n'
            'chmod 0755 "$PROJ/stage/bin/sh-hello"\n'
            'KEYS=/opt/comos-dev/projects/keys\n'
            'rm -rf "$KEYS"\n'
            'comos-pkg keygen selfhost --out-dir "$KEYS"\n'
            'if [ ! -e /opt/comos-dev/packages/user-store/abi ]; then\n'
            '  comos-pkg init --key "$KEYS/selfhost.pub.pem" --signer selfhost\n'
            'fi\n'
            'cat > "$PROJ/manifest.json" <<\'EOF\'\n'
            '{\n'
            '  "schema": "comos.pkg.manifest.v1",\n'
            '  "name": "sh-hello",\n'
            '  "version": "0.1.0",\n'
            '  "arch": "x86_64",\n'
            '  "abi": "comos-abi-1",\n'
            '  "role": "server",\n'
            '  "category": "app",\n'
            '  "license": "GPL-3.0-only",\n'
            '  "signer": "selfhost",\n'
            '  "exports": ["bin/sh-hello"]\n'
            '}\n'
            'EOF\n'
            'PKG="$PROJ/sh-hello-0.1.0.comos-pkg.tar"\n'
            'comos-pkg pack --manifest "$PROJ/manifest.json" --src "$PROJ/stage" '
            '--key "$KEYS/selfhost.key.pem" --out "$PKG"\n'
            'comos-pkg verify "$PKG"\n'
            'comos-pkg install --activate "$PKG"\n'
            '/opt/comos-dev/packages/user-store/current/bin/sh-hello --installed\n'
            '__COMOS_SCRIPT__\n'
        )
        _, run_out = sess.run_cmd('full-self-hosting', build_script)
        if 'QEMU_SELF_HOST_OK arg=--installed' not in run_out:
            raise RuntimeError(f'Activated binary marker missing in output: {run_out}')
        mode_summary = 'full-cmake-make-pack-install-exec'
        binary_output = 'QEMU_SELF_HOST_OK arg=--installed'
    else:
        # Honest fallback on frozen a24c5f8 qemu-shared base image (lacks make/cmake/zlib):
        # Verify comos-cdk did NOT falsely report self_hosting_ready=True, compile C++20 natively
        # with Bootlin g++ as UID 1000, run the binary, and exercise comos-pkg keygen + init.
        if cdk_json['capabilities']['self_hosting_ready']:
            raise RuntimeError('comos-cdk falsely claimed self_hosting_ready=True without make/cmake/zlib')

        partial_script = (
            "sh -eu <<'__COMOS_SCRIPT__'\n"
            'export PATH=/opt/comos-dev/toolchains/bin:/usr/bin:/bin\n'
            'PROJ=/opt/comos-dev/projects/sh-hello\n'
            'rm -rf "$PROJ" /opt/comos-dev/projects/keys /opt/comos-dev/packages/user-store\n'
            'mkdir -p "$PROJ"\n'
            'cat > "$PROJ/main.cpp" <<\'EOF\'\n'
            '#include <iostream>\n'
            '#include <string_view>\n'
            'int main() {\n'
            '    constexpr std::string_view tag = "QEMU_NATIVE_CPP20_OK";\n'
            '    std::cout << tag << "\\n";\n'
            '    return 0;\n'
            '}\n'
            'EOF\n'
            '/opt/comos-dev/toolchains/bin/g++ -std=c++20 -O2 "$PROJ/main.cpp" -o "$PROJ/sh-hello"\n'
            'chmod 0755 "$PROJ/sh-hello"\n'
            '"$PROJ/sh-hello"\n'
            'comos-pkg keygen selfhost --out-dir /opt/comos-dev/projects/keys\n'
            'comos-pkg --pkg-root /opt/comos-dev/packages/user-store init '
            '--key /opt/comos-dev/projects/keys/selfhost.pub.pem --signer selfhost\n'
            'comos-pkg --pkg-root /opt/comos-dev/packages/user-store status\n'
            '__COMOS_SCRIPT__\n'
        )
        _, run_out = sess.run_cmd('native-cpp-and-pkg-init', partial_script)
        if 'QEMU_NATIVE_CPP20_OK' not in run_out:
            raise RuntimeError(f'Native C++20 binary output missing: {run_out}')
        if '"store"' not in run_out and '"generations"' not in run_out and '"pkg_root"' not in run_out:
            raise RuntimeError(f'comos-pkg store status missing: {run_out}')
        mode_summary = 'qemu-shared-native-cpp20-and-pkg-init (make/cmake/zlib absent on frozen a24c5f8 rootfs)'
        binary_output = 'QEMU_NATIVE_CPP20_OK'

    if login_user == 'root':
        sess.send('exit')
        sess.wait_for(rb"# ")
    sess.send('poweroff')
    sess.wait_for(rb"reboot: Power down")
    rc = sess.proc.wait(timeout=20)
    if rc != 0:
        raise RuntimeError(f'QEMU poweroff exited with {rc}')

    return {
        'mode': mode_summary,
        'guest_non_root_user': active_user,
        'guest_uid': uid,
        'full_capable': full_capable,
        'has_make': has_make,
        'has_cmake': has_cmake,
        'has_zlib': has_zlib,
        'cdk_self_hosting_ready': cdk_json['capabilities']['self_hosting_ready'],
        'binary_output': binary_output,
        'qemu_exit_code': rc,
    }


def run_qemu_shared(images_dir: Path, sdk_source: Path, require_full: bool, timeout: int) -> dict:
    images_dir = images_dir.resolve()
    subprocess.run(['sha256sum', '-c', 'COMOS-S-SHA256SUMS'], cwd=images_dir, check=True, stdout=subprocess.DEVNULL)
    tracked = [images_dir / name for name in ('bzImage', 'rootfs.ext2', 'comos-s-data.ext4')]
    before = {p.name: sha256_file(p) for p in tracked}

    accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
    with tempfile.TemporaryDirectory(prefix='comos-sh-qemu-') as tmp:
        tdir = Path(tmp)
        dev_ext4 = tdir / 'dev.ext4'
        sdk_digest = _build_disposable_dev_ext4(sdk_source, dev_ext4, tdir)
        cmd = [
            'qemu-system-x86_64', '-accel', accel, '-m', '2048', '-smp', '2', '-vga', 'none',
            '-kernel', str(images_dir / 'bzImage'),
            '-append', 'rootwait root=/dev/vda console=ttyS0 ro',
            '-drive', f'file={images_dir / "rootfs.ext4"},format=raw,if=virtio,snapshot=on',
            '-drive', f'file={images_dir / "comos-s-data.ext4"},format=raw,if=virtio,snapshot=on',
            '-drive', f'file={dev_ext4},format=raw,if=virtio,snapshot=on',
            '-nic', 'none', '-display', 'none', '-serial', 'stdio', '-monitor', 'none',
        ]
        started = time.monotonic()
        with SerialGuestSession(cmd, tdir / 'serial.log', timeout) as sess:
            guest_report = _exercise_in_guest(
                sess, login_user='root', login_password=None, dev_user='comoss', require_full=require_full
            )
        after = {p.name: sha256_file(p) for p in tracked}
        if before != after:
            raise RuntimeError('Source images mutated during snapshot=on QEMU test')
        return {
            'status': 'PASS',
            'boot_target': 'qemu-shared',
            'sdk_digest': sdk_digest,
            'images_unchanged': True,
            'elapsed_seconds': round(time.monotonic() - started, 3),
            **guest_report,
        }


def run_image(image_path: Path, login_user: str, login_password: str | None,
              dev_user: str | None, require_full: bool, timeout: int) -> dict:
    image_path = image_path.resolve()
    if not image_path.is_file():
        raise FileNotFoundError(f'Disk image not found: {image_path}')
    before = sha256_file(image_path)
    ovmf_code, ovmf_vars = _find_ovmf()
    accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
    with tempfile.TemporaryDirectory(prefix='comos-sh-ovmf-') as tmp:
        tdir = Path(tmp)
        shutil.copyfile(ovmf_vars, tdir / 'vars.fd')
        qcow = tdir / 'overlay.qcow2'
        subprocess.run(
            ['qemu-img', 'create', '-q', '-f', 'qcow2', '-F', 'raw', '-b', str(image_path), str(qcow)],
            check=True,
        )
        cmd = [
            'qemu-system-x86_64', '-machine', 'q35', '-accel', accel,
            '-m', '2048', '-smp', '2', '-display', 'none', '-vga', 'none', '-monitor', 'none',
            '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf_code}',
            '-drive', f'if=pflash,format=raw,file={tdir / "vars.fd"}',
            '-drive', f'if=virtio,format=qcow2,file={qcow}',
            '-nic', 'none', '-serial', 'stdio',
        ]
        started = time.monotonic()
        with SerialGuestSession(cmd, tdir / 'serial.log', timeout) as sess:
            guest_report = _exercise_in_guest(
                sess, login_user=login_user, login_password=login_password,
                dev_user=dev_user, require_full=require_full,
            )
        if sha256_file(image_path) != before:
            raise RuntimeError('Source disk image mutated during qcow2 overlay test')
        return {
            'status': 'PASS',
            'boot_target': str(image_path),
            'images_unchanged': True,
            'elapsed_seconds': round(time.monotonic() - started, 3),
            **guest_report,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, default=None, help='Full comos_s_development UEFI disk image')
    parser.add_argument('--images-dir', type=Path, default=ROOT / 'output/qemu-x86_64-comos-s-shared/images')
    parser.add_argument('--sdk-source', type=Path, default=None)
    parser.add_argument('--login-user', default='root')
    parser.add_argument('--login-password', default=None)
    parser.add_argument('--dev-user', default=None)
    parser.add_argument('--require-full', action='store_true')
    parser.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()

    if args.image is not None:
        report = run_image(
            args.image, args.login_user, args.login_password,
            args.dev_user, args.require_full, args.timeout,
        )
    else:
        sdk_source = args.sdk_source or _default_sdk_source()
        report = run_qemu_shared(args.images_dir, sdk_source, args.require_full, args.timeout)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
