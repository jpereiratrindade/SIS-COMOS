#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Automated COMOS-W graphical layer & OVMF QEMU readiness verifier.

Runs SIS-COMOS-W static/image integrity gates, boots disk.img in OVMF QEMU
with snapshot=on and temporary OVMF_VARS/control disks, validates serial
DRM/seatd/Weston/SIS-GRAPH readiness markers, parses QMP screendump PPM P6
framebuffers to prove non-blank graphical composition, injects interactive UI
keys, and confirms the source disk image and control disk remain unmodified.
"""
import argparse
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

DEFAULT_COMOS_W_ROOT = Path(
    os.environ.get('COMOS_W_ROOT', '/run/media/jpereiratrindade/labeco10T/dev/cpp/SIS-COMOS-W')
)
DEFAULT_OUTPUT_NAME = 'live-uefi-x86_64-comos-w-graph-hardware-exp01'


def sha256_file(path: Path) -> str:
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def parse_ppm_p6(path: Path, min_width: int = 640, min_height: int = 480) -> tuple[int, int, bytes]:
    raw = path.read_bytes()
    tokens: list[bytes] = []
    idx = 0
    n = len(raw)

    while len(tokens) < 4 and idx < n:
        b = raw[idx]
        if b in b' \t\r\n':
            idx += 1
            continue
        if b == ord('#'):
            nl = raw.find(b'\n', idx)
            if nl == -1:
                raise ValueError('unterminated comment in PPM header')
            idx = nl + 1
            continue
        start = idx
        while idx < n and raw[idx] not in b' \t\r\n#':
            idx += 1
        tokens.append(raw[start:idx])

    if len(tokens) != 4 or idx >= n:
        raise ValueError('incomplete PPM P6 header')
    if tokens[0] != b'P6':
        raise ValueError(f'unexpected PPM magic {tokens[0]!r}; expected P6')
    try:
        width = int(tokens[1])
        height = int(tokens[2])
        maxval = int(tokens[3])
    except ValueError as exc:
        raise ValueError('invalid numeric fields in PPM header') from exc

    if maxval != 255:
        raise ValueError(f'unsupported PPM maxval {maxval}; expected 255')
    if width < min_width or height < min_height:
        raise ValueError(f'framebuffer too small: {width}x{height} < {min_width}x{min_height}')

    # Skip single whitespace byte immediately following maxval.
    if raw[idx] not in b' \t\r\n':
        raise ValueError('missing whitespace separator after PPM maxval')
    pixels = raw[idx + 1:]
    expected_bytes = width * height * 3
    if len(pixels) != expected_bytes:
        raise ValueError(f'PPM pixel buffer size mismatch: got {len(pixels)}, expected {expected_bytes}')
    return width, height, pixels


def analyze_framebuffer(width: int, height: int, pixels: bytes, stride: int = 8) -> dict:
    if stride < 1:
        raise ValueError('stride must be >= 1')
    expected = width * height * 3
    if len(pixels) != expected:
        raise ValueError(f'pixel length mismatch: {len(pixels)} != {expected}')

    sampled = 0
    non_black = 0
    colors = set()
    for y in range(0, height, stride):
        row_offset = y * width * 3
        for x in range(0, width, stride):
            pos = row_offset + x * 3
            r, g, b = pixels[pos], pixels[pos + 1], pixels[pos + 2]
            sampled += 1
            if r > 8 or g > 8 or b > 8:
                non_black += 1
            colors.add((r, g, b))

    if sampled == 0:
        raise ValueError('zero pixels sampled')
    return {
        'width': width,
        'height': height,
        'total_pixels': width * height,
        'sampled_pixels': sampled,
        'non_black_pixels': non_black,
        'non_black_ratio': round(non_black / sampled, 4),
        'unique_sampled_colors': len(colors),
        'frame_sha256': hashlib.sha256(pixels).hexdigest(),
    }


def assert_graphical_ui_rendered(
    metrics: dict,
    min_non_black_ratio: float = 0.50,
    min_unique_colors: int = 16,
) -> None:
    if metrics['non_black_ratio'] < min_non_black_ratio:
        raise ValueError(
            f"framebuffer looks blank/console-only: non_black_ratio={metrics['non_black_ratio']} < {min_non_black_ratio}"
        )
    if metrics['unique_sampled_colors'] < min_unique_colors:
        raise ValueError(
            f"framebuffer lacks graphical color diversity: unique_sampled_colors={metrics['unique_sampled_colors']} < {min_unique_colors}"
        )


def assert_console_returned(
    after_metrics: dict,
    before_metrics: dict,
    max_non_black_ratio: float = 0.05,
    max_unique_colors: int = 4,
) -> None:
    if after_metrics['frame_sha256'] == before_metrics['frame_sha256']:
        raise ValueError('framebuffer did not change after exit-console action')
    if after_metrics['non_black_ratio'] > max_non_black_ratio:
        raise ValueError(
            f"console return screen has too many lit pixels: {after_metrics['non_black_ratio']} > {max_non_black_ratio}"
        )
    if after_metrics['unique_sampled_colors'] > max_unique_colors:
        raise ValueError(
            f"console return screen has too many colors: {after_metrics['unique_sampled_colors']} > {max_unique_colors}"
        )


def validate_serial_readiness(serial_bytes: bytes, client: str = 'sis-graph') -> dict:
    fatal_tokens = (
        b'Kernel panic',
        b'Oops:',
        b'BUG: unable to handle',
        b'COMOS-BOOT: FAIL',
        b'GRAPH: stage=drm FAIL',
        b'GRAPH-SESSION: FAIL',
        b'GRAPH: stage=session FAIL',
    )
    found_fatal = [tok.decode('ascii', errors='replace') for tok in fatal_tokens if tok in serial_bytes]
    if found_fatal:
        raise ValueError(f'fatal serial markers observed: {found_fatal}')

    required_tokens = (
        b'COMOS-BOOT: RAM root mounted read-only',
        b'GRAPH: stage=drm DRM card0',
        b'status=connected',
        f'GRAPH: stage=session starting Weston and {client} as UID 1000'.encode('ascii'),
    )
    missing = [tok.decode('ascii', errors='replace') for tok in required_tokens if tok not in serial_bytes]
    if missing:
        raise ValueError(f'missing serial readiness markers: {missing}')

    return {'fatal_markers': [], 'required_markers_present': [t.decode('ascii') for t in required_tokens]}


class QMP:
    def __init__(self, path: Path):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(str(path))
        self.f = self.sock.makefile('rwb', buffering=0)
        json.loads(self.f.readline())
        self.call('qmp_capabilities')

    def call(self, execute: str, arguments=None):
        self.f.write((json.dumps({'execute': execute, 'arguments': arguments or {}}) + '\n').encode('utf-8'))
        while True:
            reply = json.loads(self.f.readline())
            if 'error' in reply:
                raise RuntimeError(str(reply['error']))
            if 'return' in reply:
                return reply['return']

    def close(self):
        self.f.close()
        self.sock.close()


def _find_ovmf() -> tuple[Path, Path]:
    for code, vars_src in (
        (Path('/usr/share/edk2/ovmf/OVMF_CODE.fd'), Path('/usr/share/edk2/ovmf/OVMF_VARS.fd')),
        (Path('/usr/share/OVMF/OVMF_CODE.fd'), Path('/usr/share/OVMF/OVMF_VARS.fd')),
    ):
        if code.is_file() and vars_src.is_file():
            return code, vars_src
    raise FileNotFoundError('OVMF firmware files not found')


def run_static_gates(comos_w_root: Path, output_dir: Path, run_native_test: bool = True) -> dict:
    images = output_dir / 'images'
    if not (images / 'disk.img').is_file():
        raise FileNotFoundError(f'COMOS-W disk image missing: {images / "disk.img"}')
    if not (output_dir / '.config').is_file():
        raise FileNotFoundError(f'COMOS-W build .config missing: {output_dir / ".config"}')

    env = os.environ.copy()
    env['PATH'] = f"{output_dir / 'host/bin'}:{output_dir / 'host/sbin'}:{env.get('PATH', '/usr/bin:/bin')}"

    if run_native_test:
        subprocess.run(['make', '-C', str(comos_w_root), 'native-test'], check=True, stdout=subprocess.DEVNULL)

    subprocess.run(
        [sys.executable, '-B', str(comos_w_root / 'tests/comos/graph-live-policy.py'), str(output_dir / '.config')],
        check=True, stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        ['sha256sum', '-c', 'COMOS-W-LIVE-SHA256SUMS'],
        cwd=images, check=True, stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        [sys.executable, '-B', str(comos_w_root / 'tests/comos/live-image-verify.py'), str(images), '--profile', 'graph'],
        env=env, check=True, stdout=subprocess.DEVNULL,
    )
    return {'native_test': run_native_test, 'graph_live_policy': 'PASS', 'sha256sums': 'PASS', 'live_image_verify': 'PASS'}


def _boot_trial(
    images: Path,
    evidence_dir: Path,
    *,
    action: str = 'exit-console',
    default_menu: bool = False,
    timeout: int = 120,
) -> dict:
    evidence_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    disk = images / 'disk.img'
    disk_before = sha256_file(disk)
    ovmf_code, ovmf_vars = _find_ovmf()
    mkfs_ext4 = shutil.which('mkfs.ext4', path=f"{images.parent / 'host/sbin'}:{os.environ.get('PATH', '/sbin:/usr/sbin:/bin:/usr/bin')}")
    if not mkfs_ext4:
        raise FileNotFoundError('mkfs.ext4 not found')

    started = time.monotonic()
    result: dict = {
        'mode': 'default-menu' if default_menu else f'diagnostic-{action}',
        'disk_sha256_before': disk_before,
    }

    with tempfile.TemporaryDirectory(prefix='comos-w-vm-') as t:
        temp = Path(t)
        shutil.copyfile(ovmf_vars, temp / 'vars.fd')
        control = temp / 'control.ext4'
        with control.open('wb') as f:
            f.truncate(32 * 1024 * 1024)
        subprocess.run([mkfs_ext4, '-q', '-F', '-L', 'COMOS_W_DATA', str(control)], check=True)
        control_before = sha256_file(control)

        accel = 'kvm' if os.access('/dev/kvm', os.R_OK | os.W_OK) else 'tcg'
        cmd = [
            'qemu-system-x86_64', '-machine', 'q35', '-accel', accel,
            '-m', '4096', '-smp', '2', '-vga', 'std', '-display', 'none', '-nic', 'none',
            '-drive', f'if=pflash,format=raw,readonly=on,file={ovmf_code}',
            '-drive', f'if=pflash,format=raw,file={temp / "vars.fd"}',
            '-drive', f'file={control},format=raw,if=virtio',
            '-device', 'qemu-xhci,id=usb',
            '-drive', f'file={disk},format=raw,if=none,id=stick,snapshot=on',
            '-device', 'usb-storage,bus=usb.0,drive=stick,id=bootusb',
            '-serial', 'stdio', '-monitor', 'none',
            '-qmp', f'unix:{temp / "qmp"},server=on,wait=off',
        ]
        serial_path = evidence_dir / 'serial.log'
        host_log = evidence_dir / 'host.log'

        with host_log.open('w') as hlog, serial_path.open('wb') as slog:
            vm = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=hlog)

            def reader():
                while True:
                    chunk = os.read(vm.stdout.fileno(), 8192)
                    if not chunk:
                        break
                    slog.write(chunk)
                    slog.flush()

            thread = threading.Thread(target=reader, daemon=True)
            thread.start()
            monitor = None

            def wait_for(token: bytes, wait_secs: int = 60):
                deadline = time.monotonic() + wait_secs
                while time.monotonic() < deadline and vm.poll() is None:
                    if token in serial_path.read_bytes():
                        return
                    time.sleep(0.1)
                raise RuntimeError(f'Timed out waiting for serial token {token!r}')

            try:
                qmp_deadline = time.monotonic() + 15
                while not (temp / 'qmp').exists() and vm.poll() is None and time.monotonic() < qmp_deadline:
                    time.sleep(0.1)
                monitor = QMP(temp / 'qmp')

                if not default_menu:
                    wait_for(b'COMOS-W Live UEFI', 30)
                    vm.stdin.write(b'c')
                    vm.stdin.flush()
                    wait_for(b'grub>', 15)
                    for line in (
                        'search --file --set=root /bzImage',
                        'linux /bzImage ro console=tty0 console=ttyS0,115200n8 comos.boot=ram comos.graph_diagnostics=serial comos.graph_client=sis-graph',
                        'initrd /comos-w-ram.cpio.gz',
                        'boot',
                    ):
                        vm.stdin.write((line + '\n').encode('ascii'))
                        vm.stdin.flush()
                        time.sleep(0.5)
                    wait_for(b'GRAPH: stage=session starting Weston and sis-graph as UID 1000', timeout)
                    time.sleep(5)
                else:
                    # Default GRUB menu boots entry 1 (5s timeout + RAM boot + Weston + sis-graph).
                    wait_for(b'COMOS-W Live UEFI', 30)
                    time.sleep(25)

                screen_ppm = evidence_dir / 'screen.ppm'
                monitor.call('screendump', {'filename': str(screen_ppm)})
                w, h, px = parse_ppm_p6(screen_ppm)
                metrics = analyze_framebuffer(w, h, px)
                assert_graphical_ui_rendered(metrics)
                result['framebuffer'] = metrics

                if not default_menu and action != 'none':
                    def key(name: str):
                        monitor.call('human-monitor-command', {'command-line': 'sendkey ' + name})
                        time.sleep(0.3)

                    indexes = {'exit-console': 2, 'poweroff': 5}
                    key('f1')
                    for _ in range(indexes[action]):
                        key('down')
                    key('ret')
                    key('y')
                    expected_code = 41 if action == 'exit-console' else 43
                    wait_for(f'session exit={expected_code}'.encode('ascii'), 30)
                    result['ui_lifecycle_code'] = expected_code

                    if action == 'poweroff':
                        vm.wait(timeout=45)
                        assert vm.returncode == 0, f'QEMU poweroff exit code {vm.returncode}'
                        result['poweroff_exit_code'] = vm.returncode
                    else:
                        wait_for(b'returning to authenticated tty2', 20)
                        time.sleep(3)
                        after_ppm = evidence_dir / 'after-action.ppm'
                        monitor.call('screendump', {'filename': str(after_ppm)})
                        aw, ah, apx = parse_ppm_p6(after_ppm)
                        after_metrics = analyze_framebuffer(aw, ah, apx)
                        assert_console_returned(after_metrics, metrics)
                        result['after_action_framebuffer'] = after_metrics

                if not default_menu:
                    result['serial_validation'] = validate_serial_readiness(serial_path.read_bytes(), client='sis-graph')
                else:
                    raw_serial = serial_path.read_bytes()
                    for fatal in (b'Kernel panic', b'Oops:', b'BUG: unable to handle'):
                        if fatal in raw_serial:
                            raise ValueError(f'fatal serial marker in default-menu boot: {fatal!r}')
            finally:
                if monitor:
                    try:
                        monitor.call('quit')
                    except (OSError, ValueError, RuntimeError):
                        pass
                    monitor.close()
                if vm.poll() is None:
                    try:
                        vm.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        vm.kill()
                        vm.wait()
                vm.stdin.close()
                vm.stdout.close()
                thread.join(timeout=5)

        result['control_disk_unchanged'] = sha256_file(control) == control_before
        result['image_unchanged'] = sha256_file(disk) == disk_before
        if not result['control_disk_unchanged'] or not result['image_unchanged']:
            raise RuntimeError('Disk or control image mutated during read-only QEMU trial')
        result['elapsed_seconds'] = round(time.monotonic() - started, 3)
        result['status'] = 'PASS'
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--comos-w-root', type=Path, default=DEFAULT_COMOS_W_ROOT)
    parser.add_argument('--output-dir', type=Path, default=None)
    parser.add_argument('--evidence-dir', type=Path, default=None)
    parser.add_argument('--action', choices=('exit-console', 'poweroff', 'none'), default='exit-console')
    parser.add_argument('--include-default-menu', action='store_true')
    parser.add_argument('--skip-native-test', action='store_true')
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()

    comos_w_root = args.comos_w_root.resolve()
    output_dir = (args.output_dir or (comos_w_root / 'output' / DEFAULT_OUTPUT_NAME)).resolve()
    static_report = run_static_gates(comos_w_root, output_dir, run_native_test=not args.skip_native_test)

    ctx = None
    if args.evidence_dir is None:
        ctx = tempfile.TemporaryDirectory(prefix='comos-w-readiness-')
        ev_root = Path(ctx.name)
    else:
        ev_root = args.evidence_dir.resolve()
        ev_root.mkdir(mode=0o700, parents=True, exist_ok=True)

    try:
        trials = []
        trials.append(
            _boot_trial(
                output_dir / 'images',
                ev_root / 'diagnostic',
                action=args.action,
                default_menu=False,
                timeout=args.timeout,
            )
        )
        if args.include_default_menu:
            trials.append(
                _boot_trial(
                    output_dir / 'images',
                    ev_root / 'default-menu',
                    action='none',
                    default_menu=True,
                    timeout=args.timeout,
                )
            )
        report = {
            'status': 'PASS',
            'comos_w_root': str(comos_w_root),
            'output_dir': str(output_dir),
            'static_gates': static_report,
            'trials': trials,
        }
        print(json.dumps(report, indent=2))
        return 0
    finally:
        if ctx is not None:
            ctx.cleanup()


if __name__ == '__main__':
    raise SystemExit(main())
