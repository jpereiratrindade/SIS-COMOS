# SPDX-License-Identifier: GPL-3.0-only
"""Authorized development workspace, PTY/process runner, and CDK probes."""
import fcntl
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path

FILE_LIMIT = 1024 * 1024
OUTPUT_LIMIT = 256 * 1024
SESSION_SCHEMA = 'comos.dev.session.v1'
JOB_PLAN_SCHEMA = 'comos.job.plan.v1'
EXEC_REQUEST_SCHEMA = 'comos.exec.request.v1'
VALID_PROJECT_NAME = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
DEV_TOOLS = ('cc', 'gcc', 'c++', 'g++', 'rustc', 'cargo', 'python3', 'git', 'make', 'cmake', 'ninja', 'gdb', 'strace')


def default_dev_root() -> Path:
    env_root = os.environ.get('COMOS_DEV_ROOT') or os.environ.get('COMOS_W_DEV_ROOT')
    if env_root:
        p = Path(env_root)
        if not p.is_absolute():
            raise ValueError('COMOS_W_DEV_ROOT must be an absolute path')
        return p
    opt_root = Path('/opt/comos-dev')
    personal = opt_root / 'users' / pwd.getpwuid(os.getuid()).pw_name
    if (os.path.ismount(opt_root) and not personal.is_symlink() and (personal / 'projects').is_dir()
            and os.access(personal / 'projects', os.W_OK | os.X_OK)):
        return personal
    projects = opt_root / 'projects'
    if (os.path.ismount(opt_root) and projects.is_dir() and not projects.is_symlink()
            and os.access(projects, os.W_OK | os.X_OK)):
        return opt_root
    return Path.home() / 'comos-dev'


def _unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError('duplicate JSON field')
        obj[k] = v
    return obj


def _is_within(child: Path, root: Path) -> bool:
    try:
        child.relative_to(root)
        return True
    except ValueError:
        return False


def _validate_rel_parts(rel_path: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(rel_path, str) or '\x00' in rel_path or len(rel_path) > 512:
        raise ValueError('invalid relative path')
    if rel_path.startswith('/'):
        raise ValueError('absolute paths are forbidden inside dev workspace')
    if rel_path in ('', '.'):
        if allow_empty:
            return []
        raise ValueError('relative file path required')
    parts = []
    for seg in rel_path.split('/'):
        if seg in ('', '.'):
            continue
        if seg == '..':
            raise ValueError('path traversal is forbidden')
        parts.append(seg)
    if not parts and not allow_empty:
        raise ValueError('relative file path required')
    return parts


class DevFileStore:
    """Confined file & project operations inside an authorized dev root."""

    def __init__(self, dev_root):
        self.root = Path(dev_root)
        self.root.mkdir(mode=0o755, parents=True, exist_ok=True)
        self.canon_root = Path(os.path.realpath(self.root))
        projects = self.root / 'projects'
        if not projects.exists():
            projects.mkdir(mode=0o700, exist_ok=True)

    def resolve(self, rel_path: str, allow_empty: bool = False) -> tuple[Path, str]:
        parts = _validate_rel_parts(rel_path, allow_empty=allow_empty)
        cur = self.canon_root
        for seg in parts:
            cur = cur / seg
            if os.path.lexists(cur):
                if os.path.islink(cur):
                    target = Path(os.path.realpath(cur))
                    if not _is_within(target, self.canon_root):
                        raise ValueError('symlink escapes dev workspace')
                    cur = target
        real = Path(os.path.realpath(cur)) if os.path.lexists(cur) else cur
        if not _is_within(real, self.canon_root):
            raise ValueError('path escapes dev workspace')
        return cur, '/'.join(parts)

    def list_dir(self, rel_path: str = '') -> dict:
        target, norm = self.resolve(rel_path, allow_empty=True)
        if not target.is_dir():
            raise ValueError('not a directory')
        entries = []
        for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if item.name.startswith('.comos-tmp-'):
                continue
            try:
                lst = item.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode):
                resolved = Path(os.path.realpath(item))
                if not _is_within(resolved, self.canon_root):
                    continue
                kind = 'dir' if resolved.is_dir() else 'file'
                size = resolved.stat().st_size if kind == 'file' else 0
            elif stat.S_ISDIR(lst.st_mode):
                kind = 'dir'
                size = 0
            elif stat.S_ISREG(lst.st_mode):
                kind = 'file'
                size = lst.st_size
            else:
                continue
            sub_rel = f'{norm}/{item.name}' if norm else item.name
            entries.append({'name': item.name, 'rel_path': sub_rel, 'kind': kind, 'size': size})
        return {'rel_path': norm, 'entries': entries}

    def read_file(self, rel_path: str) -> dict:
        target, norm = self.resolve(rel_path, allow_empty=False)
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError('regular non-symlink file required')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                raw = stream.read(FILE_LIMIT + 1)
            if len(raw) > FILE_LIMIT:
                raise ValueError('file exceeds 1 MiB limit')
        finally:
            os.close(fd)
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError as exc:
            raise ValueError('file is not valid UTF-8 text') from exc
        digest = hashlib.sha256(raw).hexdigest()
        return {'rel_path': norm, 'content': text, 'sha256': digest, 'bytes': len(raw)}

    def write_file(self, rel_path: str, content: str, expected_sha256=None, create_only: bool = False) -> dict:
        if not isinstance(content, str):
            raise ValueError('content must be a UTF-8 string')
        raw = content.encode('utf-8')
        if len(raw) > FILE_LIMIT:
            raise ValueError('file exceeds 1 MiB limit')
        target, norm = self.resolve(rel_path, allow_empty=False)
        parent = target.parent
        if not parent.is_dir() or os.path.islink(parent):
            raise ValueError('parent directory does not exist inside dev workspace')
        if os.path.lexists(target):
            if os.path.islink(target):
                raise ValueError('refusing to overwrite symlink')
            if create_only:
                raise ValueError('file already exists')
            if expected_sha256 is not None:
                cur_sha = self.read_file(norm)['sha256']
                if cur_sha != expected_sha256:
                    raise ValueError('file modified on disk; reload before saving')

        parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        tmp_name = '.comos-tmp-' + secrets.token_hex(12)
        tmp_created = False
        try:
            fd = os.open(
                tmp_name,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=parent_fd,
            )
            tmp_created = True
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp_name, target.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            tmp_created = False
            os.fsync(parent_fd)
        finally:
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
            os.close(parent_fd)
        return {'rel_path': norm, 'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}

    def mkdir(self, rel_path: str) -> dict:
        target, norm = self.resolve(rel_path, allow_empty=False)
        if os.path.lexists(target):
            if not target.is_dir():
                raise ValueError('non-directory exists at path')
            return {'rel_path': norm}
        parts = norm.split('/')
        cur = self.canon_root
        for seg in parts:
            cur = cur / seg
            if os.path.islink(cur):
                raise ValueError('symlink in mkdir path')
            if not cur.exists():
                cur.mkdir(mode=0o755)
        return {'rel_path': norm}

    def create_project(self, name: str, template: str = 'empty') -> dict:
        if not isinstance(name, str) or not VALID_PROJECT_NAME.fullmatch(name) or name in ('.', '..'):
            raise ValueError('invalid project name')
        if template not in ('empty', 'c', 'cpp', 'rust', 'python'):
            raise ValueError('unsupported project template')
        proj_rel = f'projects/{name}'
        proj_dir, _ = self.resolve(proj_rel)
        if os.path.lexists(proj_dir):
            raise ValueError('project already exists')
        self.mkdir(proj_rel)

        files = {
            f'{proj_rel}/README.md': f'# {name}\n\nCreated in COMOS-W Native Development Environment.\n',
        }
        entry = f'{proj_rel}/README.md'
        if template == 'c':
            files[f'{proj_rel}/Makefile'] = (
                'CC ?= cc\nCFLAGS ?= -Wall -Wextra -O2\n\n'
                'all: app\n\napp: main.c\n\t$(CC) $(CFLAGS) main.c -o app\n\n'
                'run: app\n\t./app\n\nclean:\n\trm -f app\n'
            )
            files[f'{proj_rel}/main.c'] = (
                '#include <stdio.h>\n\nint main(void) {\n'
                '    printf("COMOS-W C project ready\\n");\n'
                '    return 0;\n}\n'
            )
            entry = f'{proj_rel}/main.c'
        elif template == 'cpp':
            files[f'{proj_rel}/Makefile'] = (
                'CXX ?= g++\nCXXFLAGS ?= -std=c++17 -Wall -Wextra -O2\n\n'
                'all: app\n\napp: main.cpp\n\t$(CXX) $(CXXFLAGS) main.cpp -o app\n\n'
                'run: app\n\t./app\n\nclean:\n\trm -f app\n'
            )
            files[f'{proj_rel}/main.cpp'] = (
                '#include <iostream>\n\nint main() {\n'
                '    std::cout << "COMOS-W C++ project ready\\n";\n'
                '    return 0;\n}\n'
            )
            entry = f'{proj_rel}/main.cpp'
        elif template == 'rust':
            self.mkdir(f'{proj_rel}/src')
            files[f'{proj_rel}/Cargo.toml'] = (
                f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
            )
            files[f'{proj_rel}/src/main.rs'] = (
                'fn main() {\n    println!("COMOS-W Rust project ready");\n}\n'
            )
            entry = f'{proj_rel}/src/main.rs'
        elif template == 'python':
            files[f'{proj_rel}/main.py'] = (
                'def main():\n    print("COMOS-W Python project ready")\n\n\n'
                'if __name__ == "__main__":\n    main()\n'
            )
            entry = f'{proj_rel}/main.py'

        for path, body in files.items():
            self.write_file(path, body, create_only=True)
        return {'project': name, 'rel_path': proj_rel, 'template': template, 'entry_file': entry}


def _augmented_path(dev_root: Path) -> str:
    tc_bin = dev_root / 'toolchains/bin'
    base = os.environ.get('PATH', '/usr/bin:/bin')
    if tc_bin.is_dir():
        return f'{tc_bin}:{base}'
    return base


def probe_toolchains(dev_root: Path) -> dict:
    search_path = _augmented_path(dev_root)
    probe_env = dict(os.environ, PATH=search_path)
    result = {}
    for tool in DEV_TOOLS:
        resolved = shutil.which(tool, path=search_path)
        if not resolved:
            result[tool] = {'status': 'absent', 'path': None, 'version': None}
            continue
        ver_flag = '-V' if tool == 'strace' else '--version'
        version = None
        usable = False
        try:
            proc = subprocess.run(
                [resolved, ver_flag],
                capture_output=True,
                text=True,
                timeout=2,
                stdin=subprocess.DEVNULL,
                env=probe_env,
            )
            combined = (proc.stdout or proc.stderr or '').splitlines()
            if combined:
                version = combined[0].strip()[:120]
            usable = proc.returncode == 0 and version is not None
        except (OSError, subprocess.SubprocessError):
            version = None
        result[tool] = {'status': 'available' if usable else 'unusable', 'path': resolved, 'version': version}
    return result


def is_dev_root_writable(dev_root: Path) -> bool:
    try:
        if os.path.islink(dev_root) or not dev_root.is_dir():
            return False
        if os.access(dev_root, os.W_OK | os.X_OK):
            return True
        projects = dev_root / 'projects'
        return not os.path.islink(projects) and projects.is_dir() and os.access(projects, os.W_OK | os.X_OK)
    except OSError:
        return False


def is_dev_root_executable(dev_root: Path) -> bool:
    try:
        if os.path.islink(dev_root) or not dev_root.is_dir():
            return False
        st = os.statvfs(dev_root)
        st_noexec = getattr(os, 'ST_NOEXEC', 8)
        st_rdonly = getattr(os, 'ST_RDONLY', 1)
        return not bool(st.f_flag & (st_noexec | st_rdonly))
    except OSError:
        return False


def _probe_cli_tool(name: str, args: list[str], search_path: str) -> dict:
    resolved = shutil.which(name, path=search_path)
    if not resolved:
        return {'status': 'absent', 'path': None, 'version': None}
    version = None
    usable = False
    try:
        proc = subprocess.run(
            [resolved, *args],
            capture_output=True,
            text=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
            env=dict(os.environ, PATH=search_path),
        )
        combined = (proc.stdout or proc.stderr or '').splitlines()
        if combined:
            version = combined[0].strip()[:120]
        usable = proc.returncode == 0 and version is not None
    except (OSError, subprocess.SubprocessError):
        version = None
    return {'status': 'available' if usable else 'unusable', 'path': resolved, 'version': version}


def probe_pkg_store_readiness(dev_root: Path, pkg_root: Path | None = None) -> dict:
    """Strictly read-only readiness probe for COMOS-PKG store and prerequisites."""
    search_path = _augmented_path(dev_root)
    comos_pkg = _probe_cli_tool('comos-pkg', ['--help'], search_path)
    openssl = _probe_cli_tool('openssl', ['version'], search_path)

    resolved_pkg_root: Path | None = None
    invalid_reason = None
    if pkg_root is not None:
        p = Path(pkg_root)
        if not p.is_absolute():
            invalid_reason = 'pkg_root must be an absolute path'
        else:
            resolved_pkg_root = p
    else:
        env_pkg_root = os.environ.get('COMOS_PKG_ROOT')
        if env_pkg_root is not None and env_pkg_root != '':
            p = Path(env_pkg_root)
            if not p.is_absolute():
                invalid_reason = 'COMOS_PKG_ROOT must be an absolute path'
            else:
                resolved_pkg_root = p
        else:
            home_dev = Path.home() / 'comos-dev'
            try:
                is_home_dev = (dev_root == home_dev) or (dev_root.resolve() == home_dev.resolve())
            except OSError:
                is_home_dev = (dev_root == home_dev)
            if is_home_dev:
                resolved_pkg_root = Path.home() / 'comos-pkg'
            else:
                resolved_pkg_root = dev_root / 'packages' / 'user-store'

    result = {
        'ready': False,
        'pkg_root': str(resolved_pkg_root) if resolved_pkg_root is not None else '',
        'comos_pkg': comos_pkg,
        'openssl': openssl,
        'writable': False,
        'executable': False,
        'initialized': False,
        'trusted_keys': 0,
        'reason': '',
    }
    if invalid_reason is not None or resolved_pkg_root is None:
        result['reason'] = invalid_reason or 'invalid pkg_root'
        return result

    st_noexec = getattr(os, 'ST_NOEXEC', 8)
    st_rdonly = getattr(os, 'ST_RDONLY', 1)
    pkg_path = resolved_pkg_root

    try:
        if os.path.lexists(pkg_path):
            if os.path.islink(pkg_path):
                result['reason'] = 'package store path must not be a symlink'
                return result
            if not pkg_path.is_dir():
                result['reason'] = 'package store path is not a directory'
                return result
            probe_target = pkg_path
        else:
            parent = pkg_path.parent
            if not os.path.lexists(parent):
                result['reason'] = 'package store parent directory does not exist'
                return result
            if os.path.islink(parent) or not parent.is_dir():
                result['reason'] = 'package store parent must be a non-symlink directory'
                return result
            probe_target = parent

        st = os.statvfs(probe_target)
        executable = not bool(st.f_flag & (st_noexec | st_rdonly))
        writable = executable and os.access(probe_target, os.W_OK | os.X_OK)
        result['executable'] = executable
        result['writable'] = writable

        if os.path.lexists(pkg_path):
            marker_names = ('store', 'generations', 'trust', 'abi')
            if any(os.path.lexists(pkg_path / m) for m in marker_names):
                for d in ('store', 'generations', 'trust'):
                    sub = pkg_path / d
                    if not os.path.lexists(sub) or os.path.islink(sub) or not sub.is_dir():
                        result['reason'] = f'invalid or missing store directory: {d}'
                        return result
                abi_path = pkg_path / 'abi'
                if os.path.lexists(abi_path) and (os.path.islink(abi_path) or not abi_path.is_file()):
                    result['reason'] = 'invalid store abi file'
                    return result
                trusted_keys = 0
                for key_path in (pkg_path / 'trust').iterdir():
                    if key_path.name.endswith('.pub.pem') and not os.path.islink(key_path) and key_path.is_file():
                        trusted_keys += 1
                result['initialized'] = True
                result['trusted_keys'] = trusted_keys
    except OSError as exc:
        result['reason'] = f'package store probe failed: {exc}'
        return result

    if comos_pkg['status'] != 'available':
        result['reason'] = f"comos-pkg {comos_pkg['status']}"
        return result
    if openssl['status'] != 'available':
        result['reason'] = f"openssl {openssl['status']}"
        return result
    if not result['executable']:
        result['reason'] = 'package store volume is noexec or read-only'
        return result
    if not result['writable']:
        result['reason'] = 'package store is not writable'
        return result

    result['ready'] = True
    result['reason'] = 'ready' if result['initialized'] else 'ready (uninitialized store)'
    return result


class _TrackedRun:
    def __init__(self, run_id: str, proc: subprocess.Popen, cwd_rel: str, cmd_display: str, timeout_secs: int):
        self.run_id = run_id
        self.proc = proc
        self.cwd_rel = cwd_rel
        self.cmd_display = cmd_display
        self.timeout_secs = timeout_secs
        self.start_mono = time.monotonic()
        self.end_mono = None
        self.status = 'running'
        self.exit_code = None
        self.output = bytearray()
        self.truncated = False
        self.lock = threading.Lock()


class ProcessRunner:
    """Explicitly triggered non-privileged process runner confined to dev_root."""

    def __init__(self, store: DevFileStore):
        self.store = store
        self._runs: dict[str, _TrackedRun] = {}
        self._lock = threading.Lock()

    def _watch(self, run: _TrackedRun):
        try:
            while True:
                chunk = run.proc.stdout.read(4096)
                if not chunk:
                    break
                with run.lock:
                    room = OUTPUT_LIMIT - len(run.output)
                    if room > 0:
                        run.output.extend(chunk[:room])
                    if len(chunk) > room:
                        run.truncated = True
        except OSError:
            pass
        finally:
            try:
                run.proc.stdout.close()
            except OSError:
                pass
        rc = run.proc.wait()
        with run.lock:
            run.end_mono = time.monotonic()
            if run.status == 'running':
                run.status = 'exited'
                run.exit_code = rc

    def _check_timeout(self, run: _TrackedRun):
        if run.status == 'running' and (time.monotonic() - run.start_mono) > run.timeout_secs:
            self._terminate_group(run, new_status='timed_out')

    def _terminate_group(self, run: _TrackedRun, new_status: str):
        with run.lock:
            if run.status != 'running':
                return
            run.status = new_status
        try:
            os.killpg(run.proc.pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + 1.0
        while run.proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if run.proc.poll() is None:
            try:
                os.killpg(run.proc.pid, signal.SIGKILL)
            except OSError:
                pass
        rc = run.proc.wait()
        with run.lock:
            run.exit_code = rc
            if run.end_mono is None:
                run.end_mono = time.monotonic()

    def start(self, command, cwd_rel: str = 'projects', mode: str = 'argv',
              timeout_secs: int = 60, source: str = 'explicit-user-action') -> dict:
        if os.geteuid() == 0:
            raise ValueError('refusing unprivileged dev command runner as UID 0')
        if source != 'explicit-user-action':
            raise ValueError('execution refused: source must be explicit-user-action')
        if not isinstance(timeout_secs, int) or type(timeout_secs) is bool or not 1 <= timeout_secs <= 3600:
            raise ValueError('timeout_secs must be integer 1..=3600')
        if mode not in ('argv', 'shell'):
            raise ValueError('mode must be argv or shell')

        cwd_path, norm_cwd = self.store.resolve(cwd_rel, allow_empty=True)
        if not cwd_path.is_dir():
            raise ValueError('cwd is not a directory inside dev workspace')

        if mode == 'argv':
            if not isinstance(command, list) or not 1 <= len(command) <= 64:
                raise ValueError('argv must be a list of 1..=64 strings')
            for arg in command:
                if not isinstance(arg, str) or not 1 <= len(arg) <= 512 or '\x00' in arg:
                    raise ValueError('invalid argument in argv')
            exec_argv = command
            cmd_display = ' '.join(command)
        else:
            if not isinstance(command, str) or not 1 <= len(command.strip()) <= 1024 or '\x00' in command:
                raise ValueError('shell command must be 1..=1024 chars')
            exec_argv = ['/bin/sh', '-c', command]
            cmd_display = command.strip()

        with self._lock:
            if len(self._runs) >= 64:
                finished = next((rid for rid, run in self._runs.items() if run.proc.poll() is not None), None)
                if finished is None:
                    raise ValueError('64 live runs: stop a run before starting another')
                self._runs.pop(finished)
        env = os.environ.copy()
        env['PATH'] = _augmented_path(self.store.canon_root)
        env['COMOS_DEV_ROOT'] = str(self.store.canon_root)
        proc = subprocess.Popen(
            exec_argv,
            shell=False,
            cwd=cwd_path,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
        run_id = secrets.token_hex(6)
        run = _TrackedRun(run_id, proc, norm_cwd, cmd_display[:256], timeout_secs)
        with self._lock:
            self._runs[run_id] = run
        timeout = threading.Timer(timeout_secs, self._terminate_group, args=(run, 'timed_out'))
        timeout.daemon = True
        timeout.start()
        def watch():
            try:
                self._watch(run)
            finally:
                timeout.cancel()
        t = threading.Thread(target=watch, daemon=True)
        t.start()
        return {'run_id': run_id, 'pid': proc.pid, 'cwd': norm_cwd, 'status': 'running'}

    def poll(self, run_id: str) -> dict:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise ValueError('unknown run_id')
        self._check_timeout(run)
        with run.lock:
            end = run.end_mono if run.end_mono is not None else time.monotonic()
            return {
                'run_id': run.run_id,
                'pid': run.proc.pid,
                'cwd': run.cwd_rel,
                'command': run.cmd_display,
                'status': run.status,
                'exit_code': run.exit_code,
                'elapsed_secs': round(end - run.start_mono, 3),
                'output': run.output.decode('utf-8', errors='replace'),
                'truncated': run.truncated,
            }

    def stop(self, run_id: str) -> dict:
        with self._lock:
            run = self._runs.get(run_id)
        if run is None:
            raise ValueError('unknown run_id')
        self._terminate_group(run, new_status='killed')
        return self.poll(run_id)

    def stop_all(self) -> dict:
        # Signal every tracked live process group together; bounded grace period.
        with self._lock:
            runs = list(self._runs.values())
        active = []
        for run in runs:
            with run.lock:
                if run.proc.poll() is not None:
                    continue
                run.status = 'killed'
                active.append(run)
            try:
                os.killpg(run.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + 0.6
        while time.monotonic() < deadline and any(r.proc.poll() is None for r in active):
            time.sleep(0.02)
        for run in active:
            if run.proc.poll() is None:
                try:
                    os.killpg(run.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + 1.5
        for run in active:
            try:
                rc = run.proc.wait(timeout=max(0.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired as exc:
                raise ValueError('process did not stop; lifecycle cancelled') from exc
            with run.lock:
                run.exit_code = rc
                run.end_mono = time.monotonic()
        return {'stopped': len(active)}

    def list_runs(self) -> list[dict]:
        with self._lock:
            ids = list(reversed(list(self._runs.keys())))[:32]
        rows = []
        for rid in ids:
            info = self.poll(rid)
            rows.append({
                'run_id': info['run_id'],
                'pid': info['pid'],
                'cwd': info['cwd'],
                'command': info['command'],
                'status': info['status'],
                'exit_code': info['exit_code'],
                'elapsed_secs': info['elapsed_secs'],
            })
        return rows


def build_job_plan(store: DevFileStore, project_rel: str, argv: list[str], toolchain: str = 'auto') -> dict:
    proj_dir, norm_rel = store.resolve(project_rel, allow_empty=False)
    if not proj_dir.is_dir():
        raise ValueError('project directory does not exist')
    if not isinstance(argv, list) or not 1 <= len(argv) <= 64:
        raise ValueError('argv must be 1..=64 strings')
    for a in argv:
        if not isinstance(a, str) or not 1 <= len(a) <= 512:
            raise ValueError('invalid argv item')
    if not isinstance(toolchain, str) or len(toolchain) > 64:
        raise ValueError('invalid toolchain hint')

    inputs = []
    for p in sorted(proj_dir.iterdir(), key=lambda x: x.name):
        if len(inputs) >= 64:
            break
        if p.is_file() and not p.is_symlink() and p.stat().st_size <= FILE_LIMIT:
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            inputs.append({'file': p.name, 'sha256': digest, 'bytes': p.stat().st_size})

    return {
        'schema': JOB_PLAN_SCHEMA,
        'project_rel': norm_rel,
        'argv': argv,
        'toolchain': toolchain,
        'inputs': inputs,
        'local_executable_area': is_dev_root_executable(store.canon_root),
        'execution_target': 'local',
        'remote_delegation': {
            'target': 'COMOS-S',
            'status': 'prepared-not-connected',
            'requires': 'authenticated-node-identity-and-explicit-authorization',
        },
    }


def dev_namespace_paths(store: DevFileStore) -> list[str]:
    base = ['/dev', '/dev/projects', '/dev/toolchains', '/dev/runs', '/dev/ai']
    projects_dir = store.canon_root / 'projects'
    if projects_dir.is_dir():
        for entry in sorted(projects_dir.iterdir(), key=lambda p: p.name):
            if entry.is_dir() and not entry.is_symlink() and VALID_PROJECT_NAME.fullmatch(entry.name):
                base.append('/dev/projects/' + entry.name)
    return base


def inspect_dev_namespace(store: DevFileStore, runner: ProcessRunner, path: str) -> dict:
    if path == '/dev':
        projects_dir = store.canon_root / 'projects'
        count = sum(1 for p in projects_dir.iterdir() if p.is_dir() and not p.is_symlink()) if projects_dir.is_dir() else 0
        tools = probe_toolchains(store.canon_root)
        available = [k for k, v in tools.items() if v['status'] == 'available']
        return {
            'source': 'local dev workspace observation',
            'dev_root': str(store.canon_root),
            'executable': is_dev_root_executable(store.canon_root),
            'project_count': count,
            'available_tools': available,
            'delegation_status': 'local-ready; COMOS-S delegation prepared, not connected',
        }
    if path == '/dev/projects':
        listing = store.list_dir('projects')
        return {'source': 'local dev workspace observation', 'projects': listing['entries']}
    if path.startswith('/dev/projects/'):
        name = path.split('/', 3)[3]
        if not VALID_PROJECT_NAME.fullmatch(name):
            raise ValueError('invalid project path')
        listing = store.list_dir(f'projects/{name}')
        names = {e['name'] for e in listing['entries']}
        markers = [m for m in ('Makefile', 'CMakeLists.txt', 'Cargo.toml', 'pyproject.toml', '.git') if m in names]
        return {
            'source': 'local dev workspace observation',
            'project': name,
            'rel_path': f'projects/{name}',
            'build_markers': markers,
            'entries': listing['entries'],
        }
    if path == '/dev/toolchains':
        return {
            'source': 'local toolchain probe',
            'toolchain_dir': str(store.canon_root / 'toolchains'),
            'tools': probe_toolchains(store.canon_root),
        }
    if path == '/dev/runs':
        return {'source': 'explicit dev runner session', 'runs': runner.list_runs()}
    if path == '/dev/ai':
        return {
            'source': 'local cognitive slot',
            'status': 'disabled',
            'authority': 'none',
            'policy': 'LLM proposals require deterministic contract validation and explicit user approval; document text never executes.',
        }
    raise ValueError('unknown /dev resource path')


class SessionStore:
    """Atomic, non-executing persistence for active project & open editor file."""

    def __init__(self, directory):
        self.directory = Path(directory)

    def _dir(self, create: bool = False) -> int:
        if create:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        st = os.fstat(fd)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            os.close(fd)
            raise ValueError('state directory must belong to user and be private (0700)')
        return fd

    def load(self) -> dict:
        default = {
            'schema': SESSION_SCHEMA,
            'active_project': '',
            'open_file': '',
            'last_cwd': 'projects',
            'recent_commands': [],
        }
        try:
            fd = self._dir(create=False)
        except FileNotFoundError:
            return default
        try:
            try:
                f = os.open('dev_session.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                return default
            try:
                st = os.fstat(f)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
                    raise ValueError('session file must be private regular file')
                with os.fdopen(f, 'rb', closefd=False) as stream:
                    raw = stream.read(65537)
                if len(raw) > 65536:
                    raise ValueError('session file too large')
            finally:
                os.close(f)
        finally:
            os.close(fd)
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
        self._validate(obj)
        return obj

    @staticmethod
    def _validate(obj):
        if not isinstance(obj, dict) or set(obj) != {'schema', 'active_project', 'open_file', 'last_cwd', 'recent_commands'}:
            raise ValueError('invalid dev session schema')
        if obj['schema'] != SESSION_SCHEMA:
            raise ValueError('unsupported dev session schema')
        for k in ('active_project', 'open_file', 'last_cwd'):
            if not isinstance(obj[k], str) or len(obj[k]) > 512 or '\x00' in obj[k]:
                raise ValueError('invalid session string: ' + k)
            if obj[k]:
                _validate_rel_parts(obj[k], allow_empty=(k == 'last_cwd'))
        cmds = obj['recent_commands']
        if not isinstance(cmds, list) or len(cmds) > 20 or any(not isinstance(c, str) or len(c) > 256 for c in cmds):
            raise ValueError('invalid recent_commands')

    def save(self, session: dict) -> dict:
        payload = {
            'schema': SESSION_SCHEMA,
            'active_project': session.get('active_project', ''),
            'open_file': session.get('open_file', ''),
            'last_cwd': session.get('last_cwd', 'projects') or 'projects',
            'recent_commands': session.get('recent_commands', [])[:20],
        }
        self._validate(payload)
        raw = (json.dumps(payload, ensure_ascii=False, indent=2) + '\n').encode('utf-8')
        fd = self._dir(create=True)
        lock = None
        tmp = None
        try:
            lock = os.open('.dev-session.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600, dir_fd=fd)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            name = '.dev_session-' + secrets.token_hex(12)
            target = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
            tmp = name
            with os.fdopen(target, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, 'dev_session.json', src_dir_fd=fd, dst_dir_fd=fd)
            tmp = None
            os.fsync(fd)
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp, dir_fd=fd)
                except FileNotFoundError:
                    pass
            if lock is not None:
                os.close(lock)
            os.close(fd)
        return payload

