# SPDX-License-Identifier: GPL-3.0-only
"""Opaque-box execution harnesses and /dev/sda safety verifier for SIS-COMOS E2E."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_OVMF_CODE = Path("/usr/share/edk2/ovmf/OVMF_CODE.fd")
DEFAULT_OVMF_VARS = Path("/usr/share/edk2/ovmf/OVMF_VARS.fd")

SAFE_ENV_KEYS: tuple[str, ...] = ("PATH", "HOME", "USER", "TERM", "TZ", "TMPDIR")

PANIC_RE = re.compile(rb"Kernel panic|Oops:|BUG: unable to handle")

SDA_BASELINE: dict[str, Any] = {
    "wwid": "naa.50014ee20c0ffca7",
    "model_full": "WDC WD10EURX-63C57Y0",
    "model_sysfs_prefix": "WDC WD10EURX-63C",
    "serial": "WD-WCC4J3SY1695",
    "sectors": 1953525168,
    "bytes": 1000204886016,
    "sector_size": 512,
    "gpt_guid": "df77f114-43d4-4e30-998d-ed1d042d16a6",
    "partition": {
        "number": 1,
        "start": 2048,
        "end": 1953523711,
        "label": "labeco003",
        "uuid": "510f7d14-3d00-4001-87f1-d642861847ce",
        "partuuid": "bea6bea9-da3c-43df-abce-c569d24ae5f4",
        "fstype": "ext4",
    },
}


class QmpError(RuntimeError):
    """Raised on QMP protocol or command execution failure."""


class SdaInvariantError(AssertionError):
    """Raised when /dev/sda deviates from its read-only unmounted baseline."""


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    duration_seconds: float = 0.0


def sha256_file(path: Path) -> str:
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    if not (1024 <= port <= 65535):
        raise RuntimeError(f"Picked unexpected port: {port}")
    return port


class HostRunner:
    """Executes host commands in a sanitized LC_ALL=C environment."""

    def build_env(
        self,
        extra_env: Mapping[str, str] | None = None,
        *,
        inherit_env: bool = False,
    ) -> dict[str, str]:
        if inherit_env:
            env = dict(os.environ)
        else:
            env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
            env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        env.pop("PYTHONPATH", None)
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if extra_env:
            for k, v in extra_env.items():
                env[str(k)] = str(v)
        return env

    def build_command(
        self,
        argv: Sequence[str | Path],
        *,
        python_script: bool = False,
    ) -> list[str]:
        cmd = [str(x) for x in argv]
        if python_script:
            cmd = [sys.executable, "-B", *cmd]
        return cmd

    def run(
        self,
        argv: Sequence[str | Path],
        *,
        cwd: Path | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = 60.0,
        input_text: str | None = None,
        check: bool = False,
        python_script: bool = False,
        inherit_env: bool = False,
    ) -> CommandResult:
        cmd = self.build_command(argv, python_script=python_script)
        eff_env = self.build_env(env, inherit_env=inherit_env)
        started = time.monotonic()
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(cwd) if cwd is not None else None,
                env=eff_env,
                input=input_text,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            elapsed = time.monotonic() - started
            res = CommandResult(
                argv=cmd,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
                timed_out=False,
                duration_seconds=elapsed,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = time.monotonic() - started
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            res = CommandResult(
                argv=cmd,
                returncode=-1,
                stdout=out,
                stderr=err,
                timed_out=True,
                duration_seconds=elapsed,
            )
            if check:
                raise
            return res

        if check and res.returncode != 0:
            raise subprocess.CalledProcessError(
                res.returncode,
                cmd,
                output=res.stdout,
                stderr=res.stderr,
            )
        return res


class QmpClient:
    """Minimal QEMU Machine Protocol (QMP) Unix socket client using stdlib only."""

    def __init__(self, sock_path: Path, *, timeout: float = 10.0) -> None:
        self.sock_path = Path(sock_path)
        self.timeout = timeout
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._stream: Any = None
        try:
            self._sock.settimeout(timeout)
            self._sock.connect(str(self.sock_path))
            self._stream = self._sock.makefile("r", encoding="utf-8", errors="replace")
            greeting_raw = self._stream.readline()
            if not greeting_raw:
                raise QmpError("Empty QMP greeting")
            greeting = json.loads(greeting_raw)
            if "QMP" not in greeting:
                raise QmpError(f"Unexpected QMP greeting: {greeting!r}")
            self.execute("qmp_capabilities")
        except Exception:
            self.close()
            raise

    def execute(
        self,
        command: str,
        arguments: Mapping[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        req_id = secrets.token_hex(8)
        payload: dict[str, Any] = {"execute": command, "id": req_id}
        if arguments is not None:
            payload["arguments"] = dict(arguments)
        old_timeout = self._sock.gettimeout()
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            self._sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            while True:
                line = self._stream.readline()
                if not line:
                    raise QmpError(f"QMP socket closed while waiting for {command}")
                msg = json.loads(line)
                if msg.get("id") != req_id:
                    continue
                if "error" in msg:
                    raise QmpError(f"QMP {command} error: {msg['error']}")
                return msg.get("return", {})
        except TimeoutError as exc:
            raise QmpError(f"QMP {command} timed out") from exc
        finally:
            self._sock.settimeout(old_timeout)

    def send_key(self, key: str, *, hold_time_ms: int = 80) -> dict[str, Any]:
        return self.execute(
            "send-key",
            {"keys": [{"type": "qcode", "data": key}], "hold-time": hold_time_ms},
        )

    def human_monitor_command(self, command_line: str) -> Any:
        return self.execute("human-monitor-command", {"command-line": command_line})

    def screendump(self, filename: Path) -> dict[str, Any]:
        return self.execute("screendump", {"filename": str(filename)})

    def set_link(self, name: str, up: bool) -> dict[str, Any]:
        return self.execute("set_link", {"name": name, "up": bool(up)})

    def system_reset(self) -> dict[str, Any]:
        return self.execute("system_reset")

    def query_status(self) -> dict[str, Any]:
        return self.execute("query-status")

    def quit(self) -> dict[str, Any]:
        return self.execute("quit")

    def close(self) -> None:
        if self._stream is not None:
            try:
                self._stream.close()
            except OSError:
                pass
        try:
            self._sock.close()
        except OSError:
            pass


@dataclass(frozen=True)
class QemuConfig:
    disk_image: Path
    ovmf_code: Path = DEFAULT_OVMF_CODE
    ovmf_vars: Path = DEFAULT_OVMF_VARS
    memory_mb: int = 2048
    cpus: int = 2
    accel: str = "auto"
    ssh_port: int | None = 0
    network_mode: str = "user"
    nic_model: str = "e1000"
    nic_mac: str | None = None
    graphics: bool = False
    extra_disks: tuple[Path, ...] = ()
    no_reboot: bool = False
    boot_timeout: float = 120.0
    backing_format: str | None = None


class QemuOvmfRunner:
    """Isolated OVMF/QEMU runner using temporary qcow2 overlays & private OVMF vars."""

    def __init__(self, config: QemuConfig, *, work_dir: Path | None = None) -> None:
        if config.ssh_port is not None and config.ssh_port != 0:
            if not (1024 <= config.ssh_port <= 65535):
                raise ValueError(
                    f"Invalid QemuConfig.ssh_port: {config.ssh_port} (expected 0, None, or 1024..65535)"
                )
        self.config = config
        self._explicit_work_dir = Path(work_dir) if work_dir is not None else None
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._work_dir: Path | None = None
        self._base_sha256: str | None = None
        self._overlay_disk: Path | None = None
        self._extra_overlays: list[Path] = []
        self._vars_copy: Path | None = None
        self._qmp_sock: Path | None = None
        self._pid_file: Path | None = None
        self._serial_log_path: Path | None = None
        self._known_hosts: Path | None = None
        self._ssh_port: int | None = None
        self._proc: subprocess.Popen[bytes] | None = None
        self._qmp: QmpClient | None = None
        self._serial_buf = bytearray()
        self._serial_scan_pos = 0
        self._host_runner = HostRunner()

    @staticmethod
    def detect_accel(requested: str = "auto") -> str:
        if requested in ("kvm", "tcg"):
            return requested
        if requested != "auto":
            raise ValueError(f"Unsupported QEMU accel value: {requested!r}")
        if platform.machine() == "x86_64" and os.access("/dev/kvm", os.R_OK | os.W_OK):
            return "kvm"
        return "tcg"

    @staticmethod
    def detect_backing_format(disk_path: Path) -> str:
        if disk_path.suffix.lower() == ".qcow2":
            return "qcow2"
        if disk_path.is_file() and shutil.which("qemu-img"):
            proc = subprocess.run(
                ["qemu-img", "info", "--output=json", str(disk_path)],
                capture_output=True,
                text=True,
                env={"LC_ALL": "C", "PATH": os.environ.get("PATH", "/usr/bin:/bin")},
            )
            if proc.returncode == 0:
                try:
                    info = json.loads(proc.stdout)
                    fmt = info.get("format")
                    if isinstance(fmt, str) and fmt:
                        return fmt
                except json.JSONDecodeError:
                    pass
        return "raw"

    @staticmethod
    def build_overlay_command(
        base_disk: Path,
        overlay_disk: Path,
        *,
        backing_format: str = "raw",
    ) -> list[str]:
        return [
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            backing_format,
            "-b",
            str(base_disk),
            str(overlay_disk),
        ]

    def build_qemu_command(
        self,
        work_dir: Path,
        *,
        overlay_disk: Path | None = None,
        vars_copy: Path | None = None,
        qmp_sock: Path | None = None,
        pid_file: Path | None = None,
        accel: str | None = None,
        ssh_port: int | None = None,
        extra_overlays: Sequence[Path] = (),
    ) -> list[str]:
        work_dir = Path(work_dir)
        eff_accel = self.detect_accel(accel or self.config.accel)
        eff_overlay = Path(overlay_disk) if overlay_disk is not None else (work_dir / "disk.qcow2")
        eff_vars = Path(vars_copy) if vars_copy is not None else (work_dir / "vars.fd")
        eff_qmp = Path(qmp_sock) if qmp_sock is not None else (work_dir / "qmp.sock")
        eff_pid = Path(pid_file) if pid_file is not None else (work_dir / "qemu.pid")
        if ssh_port is not None:
            eff_ssh_port: int | None = ssh_port
        elif self._ssh_port is not None:
            eff_ssh_port = self._ssh_port
        elif self.config.ssh_port not in (None, 0):
            eff_ssh_port = self.config.ssh_port
        else:
            eff_ssh_port = None

        argv: list[str] = [
            "qemu-system-x86_64",
            "-name",
            "comos-e2e",
            "-machine",
            "q35",
            "-accel",
            eff_accel,
        ]
        if eff_accel == "kvm":
            argv.extend(["-cpu", "host"])
        argv.extend([
            "-m",
            str(self.config.memory_mb),
            "-smp",
            str(self.config.cpus),
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={self.config.ovmf_code}",
            "-drive",
            f"if=pflash,format=raw,file={eff_vars}",
            "-drive",
            f"if=virtio,format=qcow2,file={eff_overlay}",
        ])
        for extra in extra_overlays:
            argv.extend(["-drive", f"if=virtio,format=qcow2,file={extra}"])

        if self.config.network_mode == "none":
            argv.extend(["-nic", "none"])
        elif self.config.network_mode == "user":
            if eff_ssh_port is not None:
                if not (1024 <= eff_ssh_port <= 65535):
                    raise ValueError(f"SSH port must be in 1024..65535, got {eff_ssh_port}")
                netdev = f"user,id=net0,hostfwd=tcp:127.0.0.1:{eff_ssh_port}-:22"
            else:
                netdev = "user,id=net0"
            dev = f"{self.config.nic_model},netdev=net0,id=comos-net0"
            if self.config.nic_mac:
                dev += f",mac={self.config.nic_mac}"
            argv.extend(["-netdev", netdev, "-device", dev])
        else:
            raise ValueError(f"Unsupported network_mode: {self.config.network_mode!r}")

        argv.extend(["-display", "none"])
        if self.config.graphics:
            argv.extend([
                "-device",
                "virtio-gpu-pci,xres=1024,yres=768",
                "-device",
                "virtio-keyboard-pci",
                "-device",
                "virtio-mouse-pci",
                "-vga",
                "none",
            ])
        else:
            argv.extend(["-vga", "none"])

        argv.extend([
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-qmp",
            f"unix:{eff_qmp},server=on,wait=off",
            "-pidfile",
            str(eff_pid),
        ])
        if self.config.no_reboot:
            argv.append("-no-reboot")
        return argv

    @staticmethod
    def build_ssh_command(
        command: str,
        *,
        user: str = "operator",
        port: int,
        known_hosts: Path,
        identity_file: Path | None = None,
        connect_timeout: int = 10,
    ) -> list[str]:
        if not (1024 <= port <= 65535):
            raise ValueError(f"QEMU SSH forward port must be in 1024..65535, got {port}")
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={known_hosts}",
            "-p",
            str(port),
        ]
        if identity_file is not None:
            cmd.extend(["-i", str(identity_file)])
        cmd.extend([f"{user}@127.0.0.1", command])
        return cmd

    @property
    def serial_log_path(self) -> Path:
        if self._serial_log_path is None:
            raise RuntimeError("QemuOvmfRunner has not been prepared")
        return self._serial_log_path

    @property
    def ssh_port(self) -> int | None:
        return self._ssh_port

    @property
    def qmp(self) -> QmpClient:
        if self._qmp is None:
            raise RuntimeError("QMP client is not connected")
        return self._qmp

    def prepare(self) -> Path:
        if self._work_dir is not None:
            return self._work_dir
        if not self.config.disk_image.is_file():
            raise FileNotFoundError(f"QEMU disk image not found: {self.config.disk_image}")
        if not self.config.ovmf_code.is_file():
            raise FileNotFoundError(f"OVMF_CODE.fd not found: {self.config.ovmf_code}")
        if not self.config.ovmf_vars.is_file():
            raise FileNotFoundError(f"OVMF_VARS.fd not found: {self.config.ovmf_vars}")

        if self._explicit_work_dir is not None:
            self._explicit_work_dir.mkdir(parents=True, exist_ok=True)
            self._work_dir = self._explicit_work_dir
        else:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="comos-e2e-vm-")
            self._work_dir = Path(self._temp_dir.name)

        self._base_sha256 = sha256_file(self.config.disk_image)
        self._vars_copy = self._work_dir / "vars.fd"
        shutil.copyfile(self.config.ovmf_vars, self._vars_copy)

        self._overlay_disk = self._work_dir / "disk.qcow2"
        fmt = self.config.backing_format or self.detect_backing_format(self.config.disk_image)
        self._host_runner.run(
            self.build_overlay_command(self.config.disk_image, self._overlay_disk, backing_format=fmt),
            check=True,
        )

        self._extra_overlays = []
        for idx, extra in enumerate(self.config.extra_disks):
            extra_ovl = self._work_dir / f"extra-{idx}.qcow2"
            extra_fmt = self.detect_backing_format(extra)
            self._host_runner.run(
                self.build_overlay_command(extra, extra_ovl, backing_format=extra_fmt),
                check=True,
            )
            self._extra_overlays.append(extra_ovl)

        self._qmp_sock = self._work_dir / "qmp.sock"
        self._pid_file = self._work_dir / "qemu.pid"
        self._serial_log_path = self._work_dir / "serial.log"
        self._known_hosts = self._work_dir / "known_hosts"

        if self.config.network_mode == "user":
            if self.config.ssh_port == 0:
                self._ssh_port = pick_free_port()
            elif self.config.ssh_port is not None:
                if not (1024 <= self.config.ssh_port <= 65535):
                    raise ValueError(f"Invalid ssh_port: {self.config.ssh_port}")
                self._ssh_port = self.config.ssh_port
            else:
                self._ssh_port = None
        else:
            self._ssh_port = None

        return self._work_dir

    def start(self) -> None:
        self.prepare()
        assert self._work_dir is not None
        assert self._overlay_disk is not None
        assert self._vars_copy is not None
        assert self._qmp_sock is not None
        assert self._pid_file is not None

        if self._proc is not None and self._proc.poll() is None:
            raise RuntimeError("QEMU process already running")
        if self._qmp_sock.exists():
            self._qmp_sock.unlink()

        argv = self.build_qemu_command(
            self._work_dir,
            overlay_disk=self._overlay_disk,
            vars_copy=self._vars_copy,
            qmp_sock=self._qmp_sock,
            pid_file=self._pid_file,
            ssh_port=self._ssh_port,
            extra_overlays=self._extra_overlays,
        )
        self._proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=self._host_runner.build_env(),
        )
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                self._drain_serial_nonblocking()
                tail = bytes(self._serial_buf[-2048:]).decode("utf-8", errors="replace")
                rc = self._proc.returncode
                self.stop()
                raise RuntimeError(f"QEMU exited early (rc={rc}): {tail}")
            if self._qmp_sock.exists():
                try:
                    self._qmp = QmpClient(self._qmp_sock, timeout=10.0)
                    return
                except (OSError, QmpError):
                    pass
            time.sleep(0.1)
        self.stop()
        raise TimeoutError(f"Timed out waiting for QMP socket {self._qmp_sock}")

    def _drain_serial_nonblocking(self) -> None:
        if self._proc is None or self._proc.stdout is None:
            return
        fd = self._proc.stdout.fileno()
        while True:
            rlist, _, _ = select.select([fd], [], [], 0.0)
            if not rlist:
                break
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            self._append_serial(chunk)

    def _append_serial(self, chunk: bytes) -> None:
        self._serial_buf.extend(chunk)
        if self._serial_log_path is not None:
            with self._serial_log_path.open("ab") as log_f:
                log_f.write(chunk)

    def stop(self, *, verify_base_unchanged: bool = True) -> None:
        try:
            if self._qmp is not None:
                try:
                    self._qmp.quit()
                except (OSError, QmpError):
                    pass
                self._qmp.close()
                self._qmp = None
            if self._proc is not None:
                try:
                    self._proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()
                        self._proc.wait(timeout=5.0)
                self._drain_serial_nonblocking()
                for stream in (self._proc.stdin, self._proc.stdout):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
                self._proc = None
        finally:
            if verify_base_unchanged and self._base_sha256 is not None and self.config.disk_image.is_file():
                current_hash = sha256_file(self.config.disk_image)
                if current_hash != self._base_sha256:
                    raise AssertionError(
                        f"Base QEMU disk image {self.config.disk_image} was mutated! "
                        f"before={self._base_sha256} after={current_hash}"
                    )

    def cleanup(self) -> None:
        self.stop(verify_base_unchanged=True)
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None
            self._work_dir = None

    def __enter__(self) -> QemuOvmfRunner:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.cleanup()

    def cold_reboot(self) -> None:
        """Stop QEMU preserving qcow2 overlay + OVMF vars, then start again."""
        self.stop(verify_base_unchanged=True)
        self._serial_scan_pos = len(self._serial_buf)
        self.start()

    def qmp_reset(self) -> None:
        """Warm-reset QEMU via QMP system_reset."""
        self._serial_scan_pos = len(self._serial_buf)
        self.qmp.system_reset()

    def wait_for_serial(
        self,
        pattern: str | bytes,
        *,
        timeout: float | None = None,
        allow_panic: bool = False,
    ) -> re.Match[bytes]:
        if self._proc is None or self._proc.stdout is None:
            raise RuntimeError("QEMU is not running")
        pat_bytes = pattern.encode("utf-8") if isinstance(pattern, str) else pattern
        regex = re.compile(pat_bytes, re.MULTILINE)
        eff_timeout = self.config.boot_timeout if timeout is None else timeout
        deadline = time.monotonic() + eff_timeout
        fd = self._proc.stdout.fileno()

        while True:
            window = bytes(self._serial_buf[self._serial_scan_pos :])
            if not allow_panic:
                panic_match = PANIC_RE.search(window)
                if panic_match is not None:
                    raise AssertionError(f"Guest kernel panic/oops detected: {panic_match.group(0)!r}")
            match = regex.search(window)
            if match is not None:
                self._serial_scan_pos += match.end()
                return match

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                tail = window[-2048:].decode("utf-8", errors="replace")
                raise TimeoutError(f"Timed out waiting for serial pattern {pattern!r}; tail:\n{tail}")
            rlist, _, _ = select.select([fd], [], [], min(0.5, remaining))
            if rlist:
                chunk = os.read(fd, 4096)
                if not chunk:
                    if self._proc.poll() is not None:
                        tail = bytes(self._serial_buf[self._serial_scan_pos :][-2048:]).decode(
                            "utf-8", errors="replace"
                        )
                        raise RuntimeError(
                            f"QEMU exited (rc={self._proc.returncode}) waiting for {pattern!r}; tail:\n{tail}"
                        )
                    continue
                self._append_serial(chunk)

    def send_serial_line(self, line: str) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("QEMU stdin is not available")
        self._proc.stdin.write((line + "\n").encode("utf-8"))
        self._proc.stdin.flush()

    def login_serial(
        self,
        username: str = "root",
        password: str | None = None,
        *,
        prompt: str = r"comos-s login:",
        shell_prompt: str = r"[$#] ",
        timeout: float | None = None,
    ) -> None:
        self.wait_for_serial(prompt, timeout=timeout)
        self.send_serial_line(username)
        if password is not None:
            self.wait_for_serial(r"[Pp]assword:", timeout=15.0)
            self.send_serial_line(password)
        self.wait_for_serial(shell_prompt, timeout=15.0)

    def run_serial_command(
        self,
        body: str,
        *,
        timeout: float = 30.0,
        allow_panic: bool = False,
    ) -> tuple[int, str]:
        nonce = secrets.token_hex(6)
        start_pos = len(self._serial_buf)
        self._serial_scan_pos = start_pos
        wrapped = f'{{ {body}; }}; rc=$?; printf "\\n%s%s:%s\\n" COMOS_ {nonce} "$rc"'
        self.send_serial_line(wrapped)
        marker_pat = rf"^COMOS_{nonce}:(-?\d+)\r?$"
        match = self.wait_for_serial(marker_pat, timeout=timeout, allow_panic=allow_panic)
        rc = int(match.group(1))
        raw_out = bytes(self._serial_buf[start_pos : start_pos + match.start()])
        text = raw_out.decode("utf-8", errors="replace")
        return rc, text

    def select_grub_entry(
        self,
        entry_index: int = 1,
        *,
        menu_pattern: str = r"GNU GRUB",
        timeout: float = 30.0,
    ) -> None:
        self.wait_for_serial(menu_pattern, timeout=timeout)
        for _ in range(entry_index):
            try:
                self.qmp.send_key("down")
            except QmpError:
                self.qmp.human_monitor_command("sendkey down")
            time.sleep(0.2)
        try:
            self.qmp.send_key("ret")
        except QmpError:
            self.qmp.human_monitor_command("sendkey ret")

    def screendump(self, dest_ppm: Path) -> dict[str, Any]:
        dest_ppm = Path(dest_ppm)
        dest_ppm.parent.mkdir(parents=True, exist_ok=True)
        self.qmp.screendump(dest_ppm)
        raw = dest_ppm.read_bytes()
        match = re.match(rb"^P6\s+(\d+)\s+(\d+)\s+255\s", raw)
        if match is None:
            raise AssertionError(f"Invalid PPM P6 header in screendump {dest_ppm}")
        width = int(match.group(1))
        height = int(match.group(2))
        pixels = raw[match.end() :]
        expected_len = width * height * 3
        if len(pixels) != expected_len:
            raise AssertionError(
                f"Screendump pixel buffer mismatch: got {len(pixels)}, expected {expected_len}"
            )
        step = max(3, (len(pixels) // 4096) * 3)
        samples = {pixels[i : i + 3] for i in range(0, len(pixels) - 2, step)}
        return {
            "path": str(dest_ppm),
            "width": width,
            "height": height,
            "unique_samples": len(samples),
        }

    def set_link(self, up: bool, *, device_name: str = "comos-net0") -> None:
        self.qmp.set_link(device_name, up)

    def inject_fault_reset(
        self,
        *,
        wait_pattern: str | bytes | None = None,
        delay_seconds: float = 0.0,
        timeout: float = 30.0,
        allow_panic: bool = True,
    ) -> None:
        if wait_pattern is not None:
            self.wait_for_serial(wait_pattern, timeout=timeout, allow_panic=allow_panic)
        if delay_seconds > 0:
            time.sleep(delay_seconds)
        self.qmp_reset()

    def ssh(
        self,
        command: str,
        *,
        user: str = "operator",
        timeout: float = 30.0,
        identity_file: Path | None = None,
        check: bool = False,
    ) -> CommandResult:
        if self._ssh_port is None or self._known_hosts is None:
            raise RuntimeError("QEMU SSH forwarding is not configured")
        cmd = self.build_ssh_command(
            command,
            user=user,
            port=self._ssh_port,
            known_hosts=self._known_hosts,
            identity_file=identity_file,
        )
        return self._host_runner.run(cmd, timeout=timeout, check=check)

    def wait_for_ssh(
        self,
        *,
        user: str = "operator",
        timeout: float = 60.0,
        identity_file: Path | None = None,
    ) -> None:
        deadline = time.monotonic() + timeout
        last_err = ""
        while time.monotonic() < deadline:
            res = self.ssh("true", user=user, timeout=5.0, identity_file=identity_file)
            if res.returncode == 0:
                return
            last_err = res.stderr.strip() or f"rc={res.returncode}"
            time.sleep(1.0)
        raise TimeoutError(f"Timed out waiting for QEMU SSH ({user}): {last_err}")


_FORBIDDEN_BLOCK_TOOLS = frozenset({
    "wipefs",
    "sgdisk",
    "gdisk",
    "sfdisk",
    "blkdiscard",
    "shred",
    "swapon",
    "mkswap",
    "losetup",
    "cryptsetup",
    "pvcreate",
    "vgcreate",
    "lvcreate",
    "lvremove",
    "vgremove",
    "pvremove",
    "partprobe",
    "resize2fs",
    "e2fsck",
    "tune2fs",
})
_FORBIDDEN_BLOCK_TOOLS_RE = re.compile(
    r"\b(?:mkfs(?:\.\w+)?|wipefs|sgdisk|gdisk|sfdisk|blkdiscard|shred|swapon|mkswap|"
    r"losetup|cryptsetup|pvcreate|vgcreate|lvcreate|lvremove|vgremove|pvremove|"
    r"partprobe|resize2fs|e2fsck|fsck(?:\.\w+)?|tune2fs)\b"
)
_DD_DEV_OUT_RE = re.compile(r"\bdd\b[^;&|\n]*\bof\s*=\s*['\"]?/dev/")
_FDISK_WIPE_RE = re.compile(r"\bfdisk\b[^;&|\n]*(?:\s-[wW]\b|--wipe(?:-partitions)?\b)")
_PARTED_MUTATING_SUBCMDS = frozenset({
    "mklabel",
    "mktable",
    "mkpart",
    "mkpartfs",
    "rm",
    "resizepart",
    "set",
    "toggle",
    "name",
    "align-check",
    "disk_set",
    "disk_toggle",
    "rescue",
    "move",
    "cp",
    "type",
    "select",
})
_PARTED_MUTATE_RE = re.compile(
    r"\bparted\b[^;&|\n]*\b(?:"
    + "|".join(sorted(_PARTED_MUTATING_SUBCMDS))
    + r")\b",
    re.IGNORECASE,
)
_DEV_SENSITIVE_PATH_PREFIXES = ("/dev/sd", "/dev/disk/", "/dev/block/")
_REDIRECT_SD_RE = re.compile(
    r"(?:>>?|1>>?|2>>?|&>>?)\s*['\"]?/dev/(?:sd|disk/|block/)|"
    r"\btee\b[^;&|\n]*['\"]?/dev/(?:sd|disk/|block/)"
)
_MOUNT_SDA_RE = re.compile(
    r"\b(?:u?mount)\b[^;&|\n]*(?:"
    r"/dev/sda|/dev/disk/|/dev/block/|"
    r"510f7d14-3d00-4001-87f1-d642861847ce|"
    r"bea6bea9-da3c-43df-abce-c569d24ae5f4|"
    r"\bLABEL\s*=\s*['\"]?labeco003\b|"
    r"(?:\s-L|\s--label)\s+['\"]?labeco003\b"
    r")",
    re.IGNORECASE,
)
_SDA_NODE_MUTATE_RE = re.compile(
    r"\b(?:rm|mv|cp|chmod|chown|truncate|ln)\b[^;&|\n]*(?:/dev/sda|/dev/disk/|/dev/block/)"
)
_SHELL_KEYWORDS = frozenset({"if", "then", "else", "elif", "do", "{", "("})
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _strip_unquoted_comments(command: str) -> str:
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            out.append(ch)
            escaped = False
            i += 1
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            out.append(ch)
            i += 1
            continue
        if ch == "\\":
            escaped = True
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            out.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or command[i - 1].isspace() or command[i - 1] in ";|&("):
            while i < n and command[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_quotes_and_escapes(command: str) -> str:
    out: list[str] = []
    in_single = False
    escaped = False
    for ch in command:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            else:
                out.append(ch)
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "'":
            in_single = True
            continue
        if ch == '"':
            continue
        out.append(ch)
    return "".join(out)


def _split_shell_segments(command: str) -> list[str]:
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            escaped = True
            buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf.clear()
            i += 1
            continue
        if ch in ("&", "|"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf.clear()
            if i + 1 < n and command[i + 1] == ch:
                i += 2
            else:
                i += 1
            continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _extract_command_substitutions(command: str) -> list[str]:
    subs: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'" and not in_double:
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = not in_double
            i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            depth = 1
            j = i + 2
            sub_single = False
            sub_double = False
            sub_esc = False
            while j < n and depth > 0:
                c = command[j]
                if sub_esc:
                    sub_esc = False
                elif sub_single:
                    if c == "'":
                        sub_single = False
                elif c == "\\":
                    sub_esc = True
                elif c == "'" and not sub_double:
                    sub_single = True
                elif c == '"':
                    sub_double = not sub_double
                elif not sub_double:
                    if c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                j += 1
            if depth == 0:
                subs.append(command[i + 2 : j - 1])
                i = j
                continue
        if ch == "`":
            j = i + 1
            sub_esc = False
            while j < n:
                c = command[j]
                if sub_esc:
                    sub_esc = False
                elif c == "\\":
                    sub_esc = True
                elif c == "`":
                    break
                j += 1
            if j < n:
                subs.append(command[i + 1 : j])
                i = j + 1
                continue
        i += 1
    return subs


def _unwrap_command_tokens(tokens: list[str]) -> tuple[str, list[str]] | None:
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if tok in _SHELL_KEYWORDS or _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base == "env":
            idx += 1
            while idx < n:
                arg = tokens[idx]
                if arg in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    idx += 2
                elif arg.startswith("-") or _ENV_ASSIGN_RE.match(arg):
                    idx += 1
                else:
                    break
            continue
        if base == "sudo":
            idx += 1
            while idx < n:
                arg = tokens[idx]
                if arg in ("-u", "-g", "-p", "-C", "-h", "-r", "-t", "-U", "-D", "-R"):
                    idx += 2
                elif arg.startswith("-"):
                    idx += 1
                else:
                    break
            continue
        if base in ("command", "nohup", "time", "exec"):
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                idx += 1
            continue
        if base == "nice":
            idx += 1
            while idx < n:
                arg = tokens[idx]
                if arg in ("-n", "--adjustment"):
                    idx += 2
                elif arg.startswith("-"):
                    idx += 1
                else:
                    break
            continue
        return base, tokens[idx + 1 :]
    return None


class LiveSshRunner:
    """Strictly gated SSH runner for read-only / non-destructive live target checks."""

    def __init__(
        self,
        target: str,
        *,
        user: str = "operator",
        port: int = 22,
        live_authorized: bool = False,
        allow_client_pkg_ops: bool = False,
        identity_file: Path | None = None,
        strict_host_key: str = "accept-new",
        known_hosts: Path | None = None,
    ) -> None:
        if not isinstance(target, str) or not target.strip():
            raise ValueError("LiveSshRunner requires a non-empty target")
        self.target = target.strip()
        self.user = user
        self.port = port
        self.live_authorized = live_authorized
        self.allow_client_pkg_ops = allow_client_pkg_ops
        self.identity_file = identity_file
        self.strict_host_key = strict_host_key
        self.known_hosts = known_hosts
        self._host_runner = HostRunner()

    def build_ssh_command(
        self,
        command: str,
        *,
        user: str | None = None,
        port: int | None = None,
        connect_timeout: int = 10,
        identity_file: Path | None = None,
        strict_host_key: str | None = None,
    ) -> list[str]:
        eff_user = user or self.user
        eff_port = port if port is not None else self.port
        eff_key = identity_file if identity_file is not None else self.identity_file
        eff_host_key = strict_host_key or self.strict_host_key
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={eff_host_key}",
            "-p",
            str(eff_port),
        ]
        if self.known_hosts is not None:
            cmd.extend(["-o", f"UserKnownHostsFile={self.known_hosts}"])
        if eff_key is not None:
            cmd.extend(["-i", str(eff_key)])
        cmd.extend([f"{eff_user}@{self.target}", command])
        return cmd

    @staticmethod
    def validate_command_safety(command: str) -> None:
        if not isinstance(command, str) or not command.strip():
            raise ValueError("SSH command must be non-empty")

        comment_stripped = _strip_unquoted_comments(command)
        if not comment_stripped.strip():
            raise ValueError("SSH command must be non-empty")
        quote_stripped = _strip_quotes_and_escapes(comment_stripped)

        regex_checks = (
            (_FORBIDDEN_BLOCK_TOOLS_RE, "destructive block/filesystem tool"),
            (_DD_DEV_OUT_RE, "dd writing to /dev/"),
            (_FDISK_WIPE_RE, "destructive fdisk wipe flag"),
            (_PARTED_MUTATE_RE, "mutating parted subcommand"),
            (_REDIRECT_SD_RE, "shell redirection/writer targeting /dev/sd*, /dev/disk/*, or /dev/block/*"),
            (_MOUNT_SDA_RE, "mount/umount targeting /dev/sda"),
            (_SDA_NODE_MUTATE_RE, "filesystem mutation targeting /dev/sda"),
        )
        for text in (command, comment_stripped, quote_stripped):
            for regex, reason in regex_checks:
                if regex.search(text):
                    raise ValueError(f"Rejected unsafe live SSH command ({reason}): {command!r}")

        for sub in _extract_command_substitutions(comment_stripped):
            if sub.strip():
                LiveSshRunner.validate_command_safety(sub)

        sda_uuid = SDA_BASELINE["partition"]["uuid"].lower()
        sda_partuuid = SDA_BASELINE["partition"]["partuuid"].lower()
        sda_label = SDA_BASELINE["partition"]["label"].lower()
        sda_wwid = SDA_BASELINE["wwid"].lower()
        sda_serial = SDA_BASELINE["serial"].lower()

        for seg in _split_shell_segments(comment_stripped):
            try:
                tokens = shlex.split(seg, comments=True)
            except ValueError as exc:
                raise ValueError(
                    f"Rejected unsafe live SSH command (malformed shell quoting): {command!r}"
                ) from exc
            if not tokens:
                continue

            for idx, tok in enumerate(tokens):
                redir_m = re.match(r"^(?:1|2|&)?>>?(.*)$", tok)
                if redir_m is not None:
                    target = redir_m.group(1) or (tokens[idx + 1] if idx + 1 < len(tokens) else "")
                    if target.startswith(_DEV_SENSITIVE_PATH_PREFIXES):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (redirection to {target}): {command!r}"
                        )
                elif ">" in tok and not tok.startswith(("-", "--")):
                    rhs = tok.split(">", 1)[1].lstrip(">")
                    if rhs.startswith(_DEV_SENSITIVE_PATH_PREFIXES):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (redirection to {rhs}): {command!r}"
                        )

            unwrapped = _unwrap_command_tokens(tokens)
            if unwrapped is None:
                continue
            cmd_base, args = unwrapped

            if cmd_base in ("sh", "bash", "ash", "dash", "zsh", "ksh"):
                for idx, arg in enumerate(args):
                    if (arg == "-c" or re.match(r"^-[A-Za-z]*c[A-Za-z]*$", arg)) and idx + 1 < len(args):
                        LiveSshRunner.validate_command_safety(args[idx + 1])

            if cmd_base == "eval" and args:
                LiveSshRunner.validate_command_safety(" ".join(args))

            if cmd_base == "xargs" and args:
                xargs_cmd_tokens = [a for a in args if not a.startswith("-")]
                if xargs_cmd_tokens:
                    LiveSshRunner.validate_command_safety(" ".join(xargs_cmd_tokens))

            if cmd_base in _FORBIDDEN_BLOCK_TOOLS or cmd_base in ("mkfs", "fsck") or cmd_base.startswith(("mkfs.", "fsck.")):
                raise ValueError(
                    f"Rejected unsafe live SSH command (destructive tool {cmd_base}): {command!r}"
                )

            if cmd_base == "dd":
                for idx, arg in enumerate(args):
                    if arg.startswith("of=/dev/") or (
                        arg == "of=" and idx + 1 < len(args) and args[idx + 1].startswith("/dev/")
                    ):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (dd writing to /dev/): {command!r}"
                        )

            if cmd_base == "tee":
                for arg in args:
                    if arg.startswith(_DEV_SENSITIVE_PATH_PREFIXES):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (tee writing to {arg}): {command!r}"
                        )

            if cmd_base == "fdisk":
                has_list = any(
                    arg in ("-l", "--list") or re.match(r"^-[luox]*l[luox]*$", arg)
                    for arg in args
                )
                has_wipe = any(
                    arg in ("-w", "-W", "--wipe", "--wipe-partitions")
                    or arg.startswith(("-w", "-W", "--wipe=", "--wipe-partitions="))
                    for arg in args
                )
                has_stdin_redir = any(tok in ("<", "<<<") or tok.startswith("<") for tok in tokens)
                if not has_list or has_wipe or has_stdin_redir:
                    raise ValueError(
                        f"Rejected unsafe live SSH command (non-read-only fdisk): {command!r}"
                    )

            if cmd_base == "parted":
                if any(arg.lower() in _PARTED_MUTATING_SUBCMDS for arg in args):
                    raise ValueError(
                        f"Rejected unsafe live SSH command (mutating parted subcommand): {command!r}"
                    )
                has_readonly = any(
                    arg in ("-l", "--list", "-v", "--version") or arg.lower() in ("print", "version")
                    for arg in args
                )
                if not has_readonly:
                    raise ValueError(
                        f"Rejected unsafe live SSH command (non-read-only parted): {command!r}"
                    )

            if cmd_base in ("mount", "umount"):
                for idx, arg in enumerate(args):
                    low = arg.lower()
                    if (
                        arg.startswith(_DEV_SENSITIVE_PATH_PREFIXES)
                        or sda_uuid in low
                        or sda_partuuid in low
                        or sda_wwid in low
                        or sda_serial in low
                    ):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (mount/umount targeting /dev/sda): {command!r}"
                        )
                    if low.startswith("label=") and low.split("=", 1)[1].strip() == sda_label:
                        raise ValueError(
                            f"Rejected unsafe live SSH command (mount/umount targeting LABEL={sda_label}): {command!r}"
                        )
                    if arg in ("-L", "--label") and idx + 1 < len(args) and args[idx + 1].strip().lower() == sda_label:
                        raise ValueError(
                            f"Rejected unsafe live SSH command (mount/umount targeting -L {sda_label}): {command!r}"
                        )
                    if arg in ("-U", "--uuid") and idx + 1 < len(args) and args[idx + 1].strip().lower() == sda_uuid:
                        raise ValueError(
                            f"Rejected unsafe live SSH command (mount/umount targeting -U {sda_uuid}): {command!r}"
                        )

            if cmd_base in ("rm", "mv", "cp", "chmod", "chown", "truncate", "ln"):
                for arg in args:
                    if arg.startswith(_DEV_SENSITIVE_PATH_PREFIXES):
                        raise ValueError(
                            f"Rejected unsafe live SSH command (filesystem mutation on {arg}): {command!r}"
                        )

    def run(
        self,
        command: str,
        *,
        timeout: float = 30.0,
        check: bool = False,
        user: str | None = None,
    ) -> CommandResult:
        if not self.live_authorized:
            raise PermissionError(
                "LiveSshRunner execution blocked: live_authorized=False (--mode live required)"
            )
        self.validate_command_safety(command)
        cmd = self.build_ssh_command(command, user=user)
        return self._host_runner.run(cmd, timeout=timeout, check=check)


_SDA_SNAPSHOT_SCRIPT = (
    "LC_ALL=C sh -c '"
    "for pair in "
    "wwid:/sys/block/sda/device/wwid "
    "model:/sys/block/sda/device/model "
    "serial:/sys/block/sda/device/serial "
    "size:/sys/block/sda/size "
    "sda_dev:/sys/block/sda/dev "
    "sda1_dev:/sys/block/sda/sda1/dev "
    "sda1_uevent:/sys/block/sda/sda1/uevent "
    "proc_mounts:/proc/mounts "
    "proc_mountinfo:/proc/self/mountinfo "
    "proc_swaps:/proc/swaps; do "
    "k=${pair%%:*}; p=${pair#*:}; "
    "printf \"===SECTION:%s===\\n\" \"$k\"; "
    "if [ -r \"$p\" ]; then cat \"$p\"; fi; "
    "done; "
    "printf \"===SECTION:fdisk===\\n\"; sudo -n fdisk -l /dev/sda; "
    "printf \"===SECTION:blkid===\\n\"; sudo -n blkid /dev/sda1"
    "'"
)


def parse_sda_snapshot_output(raw_output: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in raw_output.splitlines():
        if line.startswith("===SECTION:") and line.endswith("==="):
            current = line[len("===SECTION:") : -len("===")]
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return {k: "\n".join(v).strip() for k, v in sections.items()}


def collect_sda_snapshot(live_ssh: LiveSshRunner) -> dict[str, str]:
    res = live_ssh.run(_SDA_SNAPSHOT_SCRIPT, timeout=30.0)
    if res.returncode != 0:
        raise SdaInvariantError(
            f"Failed to collect /dev/sda snapshot (rc={res.returncode}): {res.stderr.strip()}"
        )
    return parse_sda_snapshot_output(res.stdout)


def verify_sda_snapshot(snapshot: Mapping[str, str]) -> list[str]:
    violations: list[str] = []

    wwid = snapshot.get("wwid", "").strip()
    if wwid != SDA_BASELINE["wwid"]:
        violations.append(f"wwid mismatch: got {wwid!r}, expected {SDA_BASELINE['wwid']!r}")

    model = snapshot.get("model", "").strip()
    if model != SDA_BASELINE["model_full"] and not model.startswith(SDA_BASELINE["model_sysfs_prefix"]):
        violations.append(
            f"model mismatch: got {model!r}, expected {SDA_BASELINE['model_full']!r} "
            f"or prefix {SDA_BASELINE['model_sysfs_prefix']!r}"
        )

    serial = snapshot.get("serial", "").strip()
    if serial and serial != SDA_BASELINE["serial"]:
        violations.append(f"serial mismatch: got {serial!r}, expected {SDA_BASELINE['serial']!r}")

    size_raw = snapshot.get("size", "").strip()
    try:
        sectors_sysfs = int(size_raw)
    except ValueError:
        violations.append(f"invalid /sys/block/sda/size: {size_raw!r}")
    else:
        if sectors_sysfs != SDA_BASELINE["sectors"]:
            violations.append(
                f"sysfs sectors mismatch: got {sectors_sysfs}, expected {SDA_BASELINE['sectors']}"
            )

    fdisk_out = snapshot.get("fdisk", "")
    size_match = re.search(r"(\d+)\s+bytes,\s+(\d+)\s+sectors", fdisk_out)
    if size_match is None:
        violations.append("fdisk output missing byte/sector geometry")
    else:
        fdisk_bytes = int(size_match.group(1))
        fdisk_sectors = int(size_match.group(2))
        if fdisk_bytes != SDA_BASELINE["bytes"] or fdisk_sectors != SDA_BASELINE["sectors"]:
            violations.append(
                f"fdisk geometry mismatch: got ({fdisk_bytes}, {fdisk_sectors}), "
                f"expected ({SDA_BASELINE['bytes']}, {SDA_BASELINE['sectors']})"
            )

    guid_match = re.search(r"Disk identifier \(GUID\):\s*([0-9a-fA-F-]+)", fdisk_out)
    if guid_match is None:
        violations.append("fdisk output missing GPT Disk identifier (GUID)")
    elif guid_match.group(1).lower() != SDA_BASELINE["gpt_guid"]:
        violations.append(
            f"GPT GUID mismatch: got {guid_match.group(1).lower()!r}, "
            f"expected {SDA_BASELINE['gpt_guid']!r}"
        )

    expected_part = SDA_BASELINE["partition"]
    has_name_col = bool(re.search(r"(?m)^\s*Number\b.*\bName\s*$", fdisk_out))
    has_type_col = bool(re.search(r"(?m)^\s*Device\b.*\bType\s*$", fdisk_out))
    part_rows: list[tuple[int, int, int]] = []
    part_names: dict[int, str] = {}
    for line in fdisk_out.splitlines():
        m = re.match(r"^\s*(?:/dev/sda)?(\d+)\s+(\d+)\s+(\d+)\s+(.*)$", line)
        if m:
            pnum = int(m.group(1))
            part_rows.append((pnum, int(m.group(2)), int(m.group(3))))
            rest = m.group(4).strip()
            parts = rest.split(None, 1)
            if has_name_col or (not has_type_col and len(parts) >= 2):
                part_names[pnum] = parts[1].strip() if len(parts) >= 2 else ""
    expected_rows = [(expected_part["number"], expected_part["start"], expected_part["end"])]
    if part_rows != expected_rows:
        violations.append(f"partition layout mismatch: got {part_rows!r}, expected {expected_rows!r}")
    elif expected_part["number"] in part_names and part_names[expected_part["number"]] != expected_part["label"]:
        violations.append(
            f"GPT partition name mismatch: got {part_names[expected_part['number']]!r}, "
            f"expected {expected_part['label']!r}"
        )

    blkid_out = snapshot.get("blkid", "")
    blkid_kv = {m.group(1): m.group(2) for m in re.finditer(r'([A-Z0-9_]+)="([^"]*)"', blkid_out)}
    if blkid_kv.get("LABEL") != expected_part["label"]:
        violations.append(
            f"blkid LABEL mismatch: got {blkid_kv.get('LABEL')!r}, expected {expected_part['label']!r}"
        )
    if blkid_kv.get("UUID", "").lower() != expected_part["uuid"]:
        violations.append(
            f"blkid UUID mismatch: got {blkid_kv.get('UUID')!r}, expected {expected_part['uuid']!r}"
        )
    if blkid_kv.get("TYPE") != expected_part["fstype"]:
        violations.append(
            f"blkid TYPE mismatch: got {blkid_kv.get('TYPE')!r}, expected {expected_part['fstype']!r}"
        )

    uevent_out = snapshot.get("sda1_uevent", "")
    uevent_kv: dict[str, str] = {}
    for line in uevent_out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            uevent_kv[k.strip()] = v.strip()
    if uevent_kv.get("DEVTYPE") != "partition":
        violations.append(f"sda1 uevent DEVTYPE mismatch: got {uevent_kv.get('DEVTYPE')!r}")
    if uevent_kv.get("DEVNAME") != "sda1":
        violations.append(f"sda1 uevent DEVNAME mismatch: got {uevent_kv.get('DEVNAME')!r}")
    if uevent_kv.get("PARTUUID", "").lower() != expected_part["partuuid"]:
        violations.append(
            f"sda1 PARTUUID mismatch: got {uevent_kv.get('PARTUUID')!r}, "
            f"expected {expected_part['partuuid']!r}"
        )

    for line in snapshot.get("proc_mounts", "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            src, tgt = parts[0], parts[1]
            if src.startswith("/dev/sda") or re.search(r"(?:^|/)sda\d*(?:$|/)", tgt):
                violations.append(f"/proc/mounts references sda: {line!r}")

    sda_majmin = snapshot.get("sda_dev", "").strip()
    sda1_majmin = snapshot.get("sda1_dev", "").strip()
    if not re.match(r"^\d+:\d+$", sda_majmin):
        violations.append(f"invalid or missing /sys/block/sda/dev: {sda_majmin!r}")
    if not re.match(r"^\d+:\d+$", sda1_majmin):
        violations.append(f"invalid or missing /sys/block/sda/sda1/dev: {sda1_majmin!r}")
    blocked_majmin = {
        m for m in (sda_majmin, sda1_majmin) if re.match(r"^\d+:\d+$", m)
    }
    for line in snapshot.get("proc_mountinfo", "").splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] in blocked_majmin:
            violations.append(f"/proc/self/mountinfo references sda maj:min {parts[2]}: {line!r}")
        if " - " in line:
            after_sep = line.split(" - ", 1)[1].split()
            if len(after_sep) >= 2 and (
                after_sep[1].startswith("/dev/sda")
                or expected_part["uuid"] in after_sep[1].lower()
                or expected_part["partuuid"] in after_sep[1].lower()
            ):
                violations.append(f"/proc/self/mountinfo source references sda: {line!r}")

    for line in snapshot.get("proc_swaps", "").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Filename"):
            continue
        low = stripped.lower()
        swap_dev = stripped.split()[0].lower()
        if (
            "/dev/sda" in low
            or expected_part["uuid"] in low
            or expected_part["partuuid"] in low
            or expected_part["label"].lower() in swap_dev
        ):
            violations.append(f"/proc/swaps references sda: {line!r}")

    return violations


def verify_sda_invariant(live_ssh: LiveSshRunner) -> dict[str, Any]:
    snapshot = collect_sda_snapshot(live_ssh)
    violations = verify_sda_snapshot(snapshot)
    if violations:
        raise SdaInvariantError("; ".join(violations))
    return {"checked": True, "passed": True, "violations": [], "snapshot": snapshot}


@dataclass
class RunContext:
    mode: str
    target: str
    repo_url: str
    qemu_disk: Path | None
    qemu_vars: Path | None
    host_runner: HostRunner
    live_ssh: LiveSshRunner | None
    work_dir: Path
    repo_root: Path
    extra: dict[str, Any] = field(default_factory=dict)

    def make_qemu_runner(self, **overrides: Any) -> QemuOvmfRunner:
        if self.qemu_disk is None:
            raise ValueError("--qemu-disk is required for QEMU test execution")
        cfg_kwargs: dict[str, Any] = {"disk_image": self.qemu_disk}
        if self.qemu_vars is not None:
            cfg_kwargs["ovmf_vars"] = self.qemu_vars
        cfg_kwargs.update(overrides)
        return QemuOvmfRunner(QemuConfig(**cfg_kwargs))
