# SPDX-License-Identifier: GPL-3.0-only
"""COMOS-PKG: transactional, signed, generation-based local package manager."""
import fcntl
import hashlib
import io
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import ssl as _ssl
except ImportError:
    _ssl = None

try:
    import elf_closure
except ImportError:
    _self_dir = str(Path(__file__).resolve().parent)
    if _self_dir not in sys.path:
        sys.path.insert(0, _self_dir)
    import elf_closure

MANIFEST_SCHEMA = 'comos.pkg.manifest.v1'
GENERATION_SCHEMA = 'comos.pkg.generation.v1'
INDEX_SCHEMA = 'comos.pkg.index.v1'
DEFAULT_ABI = 'comos-abi-1'
DEFAULT_ARCH = 'x86_64'
DEFAULT_ROLE = 'workstation'

MANIFEST_LIMIT = 64 * 1024
PAYLOAD_LIMIT = 512 * 1024 * 1024
INDEX_LIMIT = 4 * 1024 * 1024
MAX_FILES = 128
MAX_GENERATIONS = 128
ED25519_DER_PREFIX = bytes.fromhex('302a300506032b6570032100')

RE_NAME = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')
RE_SIGNER = re.compile(r'^[a-z0-9._-]{1,64}$')
RE_VERSION = re.compile(r'^[0-9]+\.[0-9]+\.[0-9]+(?:[+-][A-Za-z0-9._-]+)?$')
RE_TOKEN = re.compile(r'^[A-Za-z0-9._-]{1,64}$')
RE_SHA256 = re.compile(r'^[0-9a-f]{64}$')
RE_STORE_ID = re.compile(r'^[a-z0-9][a-z0-9._-]{0,127}$')
RE_PKG_ARCHIVE = re.compile(r'^[a-z0-9][a-z0-9._+-]*\.comos-pkg\.tar$')
EXPORT_PREFIXES = ('bin/', 'lib/', 'share/', 'include/')
CATEGORIES = ('cdk', 'tool', 'kernel-sis', 'app', 'runtime', 'intelligence', 'model', 'dataset')
MANIFEST_FIELDS = {
    'schema', 'name', 'version', 'arch', 'abi', 'role', 'category',
    'license', 'payload_sha256', 'payload_bytes', 'signer',
    'dependencies', 'files', 'exports',
}
FILE_ENTRY_FIELDS = {'path', 'size', 'sha256', 'executable'}


def default_pkg_root() -> Path:
    env_root = os.environ.get('COMOS_PKG_ROOT')
    if env_root:
        p = Path(env_root)
        if not p.is_absolute():
            raise ValueError('COMOS_PKG_ROOT must be an absolute path')
        return p
    dev_mount = Path('/opt/comos-dev')
    username = pwd.getpwuid(os.getuid()).pw_name
    personal = dev_mount / 'users' / username / 'packages'
    if (os.path.ismount(dev_mount) and not personal.is_symlink() and personal.is_dir()
            and os.access(personal, os.W_OK | os.X_OK)):
        return personal / 'user-store'
    packages = dev_mount / 'packages'
    if (os.path.ismount(dev_mount) and packages.is_dir() and not packages.is_symlink()
            and os.access(packages, os.W_OK | os.X_OK)):
        return packages / 'user-store'
    # Host development / observation fallback. Mutations reject a noexec store.
    return Path.home() / 'comos-pkg'


def _require_executable_store(path: Path):
    probe = path
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if os.statvfs(probe).f_flag & (os.ST_NOEXEC | os.ST_RDONLY):
        raise ValueError('package store needs a writable executable volume; provision COMOS_DEV')


def default_trust_dir(pkg_root: Path) -> Path:
    env_trust = os.environ.get('COMOS_PKG_TRUST_DIR')
    if env_trust:
        p = Path(env_trust)
        if not p.is_absolute():
            raise ValueError('COMOS_PKG_TRUST_DIR must be an absolute path')
        return p
    return pkg_root / 'trust'


def _rust_verify_bin() -> Path | None:
    for root in (() if Path(__file__).parent == Path('/usr/lib/comos') else (Path(__file__).absolute().parents[1], Path(__file__).resolve().parents[2])):
        repo_bin = root / 'build/comos-pkg-verify'
        if repo_bin.is_file() and os.access(repo_bin, os.X_OK):
            return repo_bin
    sys_bin = Path('/usr/bin/comos-pkg-verify')
    if sys_bin.is_file() and os.access(sys_bin, os.X_OK):
        return sys_bin
    return None


def _unique_pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f'duplicate JSON field: {k}')
        obj[k] = v
    return obj


def _is_safe_rel(path: str) -> bool:
    if not isinstance(path, str) or not path or len(path) > 240 or path.startswith('/') or '\x00' in path:
        return False
    parts = path.split('/')
    return 1 <= len(parts) <= 12 and all(re.fullmatch(r'[A-Za-z0-9._-]{1,96}', part) for part in parts)


def _read_regular(path: Path, max_bytes: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError(f'invalid regular file or size limit exceeded: {path}')
        with os.fdopen(fd, 'rb', closefd=False) as f:
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f'file exceeds limit: {path}')
        return data
    finally:
        os.close(fd)


def _sync_dir(path: Path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def validate_ed25519_pubkey(pub_path: Path):
    if not pub_path.is_file() or os.path.islink(pub_path):
        raise ValueError(f'public key must be a regular non-symlink file: {pub_path}')
    proc = subprocess.run(
        ['openssl', 'pkey', '-pubin', '-in', str(pub_path), '-outform', 'DER'],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=10,
    )
    if proc.returncode != 0 or len(proc.stdout) != 44 or not proc.stdout.startswith(ED25519_DER_PREFIX):
        raise ValueError('Ed25519 public key required')


def validate_manifest_dict(obj: dict, expect_abi=None, expect_arch=None, expect_role=None) -> dict:
    if not isinstance(obj, dict):
        raise ValueError('manifest must be a JSON object')
    extra = set(obj) - MANIFEST_FIELDS
    if extra:
        raise ValueError(f'forbidden or unknown manifest field: {sorted(extra)[0]}')
    missing = MANIFEST_FIELDS - set(obj)
    if missing:
        raise ValueError(f'missing manifest fields: {sorted(missing)}')
    if obj['schema'] != MANIFEST_SCHEMA:
        raise ValueError('unsupported manifest schema')
    if not isinstance(obj['name'], str) or not RE_NAME.fullmatch(obj['name']):
        raise ValueError('invalid package name')
    if not isinstance(obj['version'], str) or not RE_VERSION.fullmatch(obj['version']):
        raise ValueError('invalid package version')

    arch = obj['arch']
    if arch not in ('x86_64', 'noarch'):
        raise ValueError(f'unsupported arch: {arch}')
    if expect_arch and arch != 'noarch' and arch != expect_arch:
        raise ValueError(f'arch mismatch: got {arch}, expected {expect_arch} or noarch')

    abi = obj['abi']
    if not isinstance(abi, str) or not RE_TOKEN.fullmatch(abi):
        raise ValueError('invalid abi')
    if expect_abi and abi != expect_abi:
        raise ValueError(f'abi mismatch: got {abi}, expected {expect_abi}')

    role = obj['role']
    if role not in ('shared', 'workstation', 'server'):
        raise ValueError(f'invalid role: {role}')
    if expect_role and role != 'shared' and role != expect_role:
        raise ValueError(f'role mismatch: got {role}, expected {expect_role} or shared')

    cat = obj['category']
    if cat not in CATEGORIES:
        raise ValueError('invalid category')
    if not isinstance(obj['license'], str) or not RE_TOKEN.fullmatch(obj['license']):
        raise ValueError('invalid license')
    if not isinstance(obj['payload_sha256'], str) or not RE_SHA256.fullmatch(obj['payload_sha256']):
        raise ValueError('invalid payload_sha256')
    pbytes = obj['payload_bytes']
    if type(pbytes) is not int or not 1 <= pbytes <= PAYLOAD_LIMIT:
        raise ValueError('invalid payload_bytes')
    if not isinstance(obj['signer'], str) or not RE_SIGNER.fullmatch(obj['signer']):
        raise ValueError('invalid signer')

    if obj['dependencies'] != []:
        raise ValueError('v1 requires a self-contained package; dependencies unsupported')

    files = obj['files']
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError('files must contain 1..=128 entries')
    seen_files = set()
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != FILE_ENTRY_FIELDS:
            raise ValueError('invalid file entry fields')
        fpath = entry['path']
        if not _is_safe_rel(fpath):
            raise ValueError(f'invalid file path: {fpath}')
        if fpath in seen_files:
            raise ValueError(f'duplicate file path: {fpath}')
        seen_files.add(fpath)
        if type(entry['size']) is not int or not 0 <= entry['size'] <= PAYLOAD_LIMIT:
            raise ValueError(f'invalid file size: {fpath}')
        if not isinstance(entry['sha256'], str) or not RE_SHA256.fullmatch(entry['sha256']):
            raise ValueError(f'invalid file sha256: {fpath}')
        if type(entry['executable']) is not bool:
            raise ValueError(f'invalid executable flag: {fpath}')
        if entry['executable'] and cat in ('model', 'dataset'):
            raise ValueError(f'executable file forbidden in {cat} package: {fpath}')

    for fpath in seen_files:
        parts = fpath.split('/')
        if any('/'.join(parts[:i]) in seen_files for i in range(1, len(parts))):
            raise ValueError(f'file/directory collision: {fpath}')

    exports = obj['exports']
    if not isinstance(exports, list) or len(exports) > 256:
        raise ValueError('invalid exports list')
    seen_exports = set()
    for item in exports:
        if not _is_safe_rel(item) or not item.startswith(EXPORT_PREFIXES) or '/' not in item:
            raise ValueError(f'invalid export path: {item}')
        if item in seen_exports:
            raise ValueError(f'duplicate export path: {item}')
        if item not in seen_files:
            raise ValueError(f'exported path missing from files inventory: {item}')
        seen_exports.add(item)
    return obj


def _rust_verify_file(kind: str, path: Path, expect_abi=None, expect_arch=None, expect_role=None):
    verifier = _rust_verify_bin()
    if verifier is None:
        return
    cmd = [str(verifier), kind, str(path)]
    if kind == 'manifest':
        if expect_abi:
            cmd += ['--expect-abi', expect_abi]
        if expect_arch:
            cmd += ['--expect-arch', expect_arch]
        if expect_role:
            cmd += ['--expect-role', expect_role]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ValueError((proc.stderr or proc.stdout).strip() or 'rust verifier rejected file')


def keygen(signer_id: str, out_dir: Path) -> dict:
    if not RE_SIGNER.fullmatch(signer_id):
        raise ValueError('invalid signer_id')
    out_dir = Path(out_dir)
    out_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
    priv = out_dir / f'{signer_id}.key.pem'
    pub = out_dir / f'{signer_id}.pub.pem'
    if os.path.lexists(priv) or os.path.lexists(pub):
        raise ValueError('key files already exist; refusing overwrite')
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(priv)],
                   check=True, capture_output=True)
    os.chmod(priv, 0o600)
    subprocess.run(['openssl', 'pkey', '-in', str(priv), '-pubout', '-out', str(pub)],
                   check=True, capture_output=True)
    os.chmod(pub, 0o644)
    validate_ed25519_pubkey(pub)
    return {'signer': signer_id, 'private_key': str(priv), 'public_key': str(pub)}


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644):
    parent = path.parent
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    tmp_name = '.pkg-tmp-' + secrets.token_hex(10)
    created = False
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            mode,
            dir_fd=parent_fd,
        )
        created = True
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
        os.replace(tmp_name, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        created = False
        os.fsync(parent_fd)
    finally:
        if created:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)


def _verify_ed25519_sig(manifest_raw: bytes, sig_raw: bytes, pub_key: Path, tmp_base: Path):
    if len(sig_raw) != 64:
        raise ValueError('expected 64-byte Ed25519 signature')
    validate_ed25519_pubkey(pub_key)
    tag = secrets.token_hex(8)
    m_tmp = tmp_base / f'.verify-{tag}.json'
    s_tmp = tmp_base / f'.verify-{tag}.sig'
    try:
        _atomic_write_bytes(m_tmp, manifest_raw, mode=0o600)
        _atomic_write_bytes(s_tmp, sig_raw, mode=0o600)
        proc = subprocess.run(
            ['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(pub_key),
             '-rawin', '-in', str(m_tmp), '-sigfile', str(s_tmp)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0:
            raise ValueError('Ed25519 signature verification failed')
    finally:
        m_tmp.unlink(missing_ok=True)
        s_tmp.unlink(missing_ok=True)


def init_store(pkg_root: Path, pub_key: Path, signer_id: str, abi: str = DEFAULT_ABI) -> dict:
    if os.geteuid() == 0:
        raise ValueError('do not run user-private store initialization as root')
    if not RE_SIGNER.fullmatch(signer_id):
        raise ValueError('invalid signer_id')
    if not RE_TOKEN.fullmatch(abi):
        raise ValueError('invalid abi')
    pkg_root = Path(pkg_root).absolute()
    _require_executable_store(pkg_root)
    pub_key = Path(pub_key)
    if os.path.lexists(pkg_root):
        raise ValueError(f'store already exists: {pkg_root}')
    validate_ed25519_pubkey(pub_key)
    key_bytes = _read_regular(pub_key, MANIFEST_LIMIT)

    pkg_root.mkdir(mode=0o700)
    (pkg_root / 'store').mkdir(mode=0o700)
    (pkg_root / 'generations').mkdir(mode=0o700)
    (pkg_root / 'trust').mkdir(mode=0o700)
    _atomic_write_bytes(pkg_root / 'trust' / f'{signer_id}.pub.pem', key_bytes, mode=0o400)
    _atomic_write_bytes(pkg_root / 'abi', (abi + '\n').encode('ascii'), mode=0o400)
    _sync_dir(pkg_root)
    _sync_dir(pkg_root.parent)
    return {'initialized': True, 'pkg_root': str(pkg_root), 'signer': signer_id, 'abi': abi}


def _writable_tmp_base(preferred: Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if preferred is not None:
        candidates.append(preferred)
    try:
        candidates.append(default_pkg_root())
    except ValueError:
        pass
    for c in candidates:
        if c.is_dir() and not os.path.islink(c) and os.access(c, os.W_OK | os.X_OK):
            return c
    return None


def pack_package(manifest_meta: dict, src_dir: Path, priv_key: Path, out_tar: Path, *,
                 rootfs: Path | str | None = None, libc_path: Path | str | None = None,
                 admit: bool = True) -> dict:
    src_dir = Path(src_dir)
    priv_key = Path(priv_key)
    out_tar = Path(out_tar)
    if not src_dir.is_dir() or os.path.islink(src_dir):
        raise ValueError('src_dir must be a regular directory')
    if not priv_key.is_file() or os.path.islink(priv_key):
        raise ValueError('private key must be a regular file')

    canon_src = Path(os.path.realpath(src_dir))
    payload_buf = io.BytesIO()
    file_entries = []

    entries = []
    for root, dirs, files in os.walk(canon_src, followlinks=False):
        dirs.sort()
        files.sort()
        root_p = Path(root)
        for d in dirs:
            p = root_p / d
            if os.path.islink(p):
                raise ValueError(f'symlinks forbidden in source payload: {p}')
            rel = p.relative_to(canon_src).as_posix()
            if not _is_safe_rel(rel):
                raise ValueError(f'unsafe relative dir path: {rel}')
            entries.append(('dir', rel, p))
        for fn in files:
            p = root_p / fn
            if os.path.islink(p):
                raise ValueError(f'symlinks forbidden in source payload: {p}')
            st = p.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f'only regular files allowed in payload: {p}')
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                raise ValueError(f'setuid/setgid forbidden in payload: {p}')
            rel = p.relative_to(canon_src).as_posix()
            if not _is_safe_rel(rel):
                raise ValueError(f'unsafe relative file path: {rel}')
            entries.append(('file', rel, p))

    if admit:
        elf_closure.admit_payload(canon_src, rootfs=rootfs, libc_path=libc_path)

    with tarfile.open(fileobj=payload_buf, mode='w:gz', format=tarfile.USTAR_FORMAT) as tf:
        for kind, rel, p in entries:
            ti = tarfile.TarInfo(rel)
            ti.uid = 0
            ti.gid = 0
            ti.uname = 'root'
            ti.gname = 'root'
            ti.mtime = 0
            if kind == 'dir':
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tf.addfile(ti)
            else:
                raw = p.read_bytes()
                ti.size = len(raw)
                is_exec = bool(p.stat().st_mode & stat.S_IXUSR) or rel.startswith('bin/')
                ti.mode = 0o755 if is_exec else 0o644
                tf.addfile(ti, io.BytesIO(raw))
                file_entries.append({
                    'path': rel,
                    'size': len(raw),
                    'sha256': hashlib.sha256(raw).hexdigest(),
                    'executable': is_exec,
                })

    payload_bytes = payload_buf.getvalue()
    manifest = dict(manifest_meta)
    manifest['schema'] = MANIFEST_SCHEMA
    manifest.setdefault('dependencies', [])
    manifest['files'] = sorted(file_entries, key=lambda x: x['path'])
    manifest['payload_sha256'] = hashlib.sha256(payload_bytes).hexdigest()
    manifest['payload_bytes'] = len(payload_bytes)
    validate_manifest_dict(manifest)

    manifest_raw = (json.dumps(manifest, ensure_ascii=True, indent=2) + '\n').encode('utf-8')

    tmp_dir = out_tar.parent
    tmp_dir.mkdir(parents=True, exist_ok=True)
    stage_prefix = secrets.token_hex(8)
    m_path = tmp_dir / f'.{stage_prefix}-manifest.json'
    s_path = tmp_dir / f'.{stage_prefix}-manifest.sig'
    try:
        m_path.write_bytes(manifest_raw)
        _rust_verify_file('manifest', m_path)
        subprocess.run(
            ['openssl', 'pkeyutl', '-sign', '-inkey', str(priv_key), '-rawin',
             '-in', str(m_path), '-out', str(s_path)],
            check=True,
            capture_output=True,
        )
        sig_bytes = s_path.read_bytes()
        if len(sig_bytes) != 64:
            raise ValueError('expected 64-byte Ed25519 signature')
    finally:
        m_path.unlink(missing_ok=True)
        s_path.unlink(missing_ok=True)

    outer_buf = io.BytesIO()
    with tarfile.open(fileobj=outer_buf, mode='w', format=tarfile.USTAR_FORMAT) as tf:
        for name, data in (('manifest.json', manifest_raw), ('manifest.sig', sig_bytes), ('payload.tar.gz', payload_bytes)):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))

    _atomic_write_bytes(out_tar, outer_buf.getvalue(), mode=0o644)
    return {
        'package': str(out_tar),
        'name': manifest['name'],
        'version': manifest['version'],
        'store_id': f"{manifest['name']}-{manifest['version']}-{manifest['payload_sha256'][:12]}",
        'payload_sha256': manifest['payload_sha256'],
        'payload_bytes': manifest['payload_bytes'],
    }


def _open_gzip_tar(payload_raw: bytes) -> tarfile.TarFile:
    try:
        return tarfile.open(fileobj=io.BytesIO(payload_raw), mode='r:gz')
    except tarfile.CompressionError:
        gunzip = shutil.which('gunzip', path='/bin:/usr/bin') or '/bin/gunzip'
        proc = subprocess.run([gunzip, '-c'], input=payload_raw, capture_output=True, check=True, timeout=60)
        return tarfile.open(fileobj=io.BytesIO(proc.stdout), mode='r:')


def verify_package(pkg_tar: Path, trust_dir: Path, expect_abi=DEFAULT_ABI,
                   expect_arch=DEFAULT_ARCH, expect_role=DEFAULT_ROLE, *,
                   rootfs: Path | str | None = None, libc_path: Path | str | None = None,
                   admit: bool = True) -> tuple[dict, bytes, bytes, bytes]:
    pkg_tar = Path(pkg_tar)
    trust_dir = Path(trust_dir)
    if not pkg_tar.is_file() or os.path.islink(pkg_tar):
        raise ValueError('package archive must be a regular non-symlink file')

    with tarfile.open(pkg_tar, mode='r:*') as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        if sorted(names) != ['manifest.json', 'manifest.sig', 'payload.tar.gz'] or len(names) != 3:
            raise ValueError('package archive must contain strictly manifest.json, manifest.sig, payload.tar.gz')
        blobs = {}
        for m in members:
            if not m.isreg():
                raise ValueError(f'non-regular outer package member: {m.name}')
            limit = MANIFEST_LIMIT if m.name != 'payload.tar.gz' else PAYLOAD_LIMIT
            if m.size <= 0 or m.size > limit:
                raise ValueError(f'outer member size out of bounds: {m.name}')
            with tf.extractfile(m) as f:
                blobs[m.name] = f.read(limit + 1)
            if len(blobs[m.name]) > limit:
                raise ValueError(f'outer member exceeded size limit: {m.name}')

    manifest = json.loads(blobs['manifest.json'].decode('utf-8'), object_pairs_hook=_unique_pairs)
    validate_manifest_dict(manifest, expect_abi=expect_abi, expect_arch=expect_arch, expect_role=expect_role)

    pub_key = trust_dir / f"{manifest['signer']}.pub.pem"
    tmp_base = _writable_tmp_base(trust_dir.parent) or Path('/tmp')
    m_tmp = tmp_base / f'.rust-{secrets.token_hex(6)}.json'
    try:
        _atomic_write_bytes(m_tmp, blobs['manifest.json'], mode=0o600)
        _rust_verify_file('manifest', m_tmp, expect_abi=expect_abi, expect_arch=expect_arch, expect_role=expect_role)
    finally:
        m_tmp.unlink(missing_ok=True)

    _verify_ed25519_sig(blobs['manifest.json'], blobs['manifest.sig'], pub_key, tmp_base)

    payload_raw = blobs['payload.tar.gz']
    if len(payload_raw) != manifest['payload_bytes']:
        raise ValueError('payload byte count mismatch')
    if hashlib.sha256(payload_raw).hexdigest() != manifest['payload_sha256']:
        raise ValueError('payload SHA-256 mismatch')

    expected_files = {f['path']: f for f in manifest['files']}
    seen_payload_files = set()
    elf_members: list[tuple[str, bytes]] = []
    with _open_gzip_tar(payload_raw) as ptf:
        for m in ptf.getmembers():
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo():
                raise ValueError(f'forbidden special/link entry in payload: {m.name}')
            if m.mode & (stat.S_ISUID | stat.S_ISGID):
                raise ValueError(f'setuid/setgid mode forbidden in payload: {m.name}')
            if not _is_safe_rel(m.name):
                raise ValueError(f'unsafe payload path: {m.name}')
            if m.isreg():
                if m.name in seen_payload_files:
                    raise ValueError(f'duplicate payload member: {m.name}')
                seen_payload_files.add(m.name)
                if m.name not in expected_files:
                    raise ValueError(f'unlisted payload file: {m.name}')
                spec = expected_files[m.name]
                with ptf.extractfile(m) as src_f:
                    content = src_f.read(spec['size'] + 1)
                if len(content) != spec['size'] or hashlib.sha256(content).hexdigest() != spec['sha256']:
                    raise ValueError(f'payload file digest/size mismatch: {m.name}')
                if admit and content[:4] == b'\x7fELF':
                    elf_members.append((m.name, content))
            elif not m.isdir():
                raise ValueError(f'unsupported payload member type: {m.name}')

    if seen_payload_files != set(expected_files):
        raise ValueError('payload missing files declared in manifest')

    if admit and elf_members:
        stage_dir_base = _writable_tmp_base(trust_dir.parent)
        with tempfile.TemporaryDirectory(prefix='.comos-admit-', dir=stage_dir_base) as tmp_stage:
            stage_root = Path(tmp_stage)
            for rel_name, content in elf_members:
                dest = stage_root / rel_name
                dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                dest.write_bytes(content)
            elf_closure.admit_payload(stage_root, rootfs=rootfs, libc_path=libc_path)

    return manifest, blobs['manifest.json'], blobs['manifest.sig'], payload_raw


class PkgStore:
    """Transactional package store and atomic generation switcher."""

    def __init__(self, pkg_root=None, trust_dir=None, abi=None, arch=DEFAULT_ARCH, role=DEFAULT_ROLE,
                 rootfs=None, libc_path=None, admit=True):
        self.root = Path(pkg_root or default_pkg_root())
        self.trust_dir = Path(trust_dir or default_trust_dir(self.root))
        abi_file = self.root / 'abi'
        if abi is not None:
            self.abi = abi
        elif abi_file.is_file() and not os.path.islink(abi_file):
            self.abi = _read_regular(abi_file, 128).decode('ascii').strip()
        else:
            self.abi = DEFAULT_ABI
        self.arch = arch
        self.role = role
        self.rootfs = rootfs
        self.libc_path = libc_path
        self.admit = admit
        self.store_dir = self.root / 'store'
        self.gen_dir = self.root / 'generations'
        self.current_link = self.root / 'current'

    def _ensure_dirs(self):
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.store_dir.mkdir(mode=0o700, exist_ok=True)
        self.gen_dir.mkdir(mode=0o700, exist_ok=True)
        self.trust_dir.mkdir(mode=0o700, exist_ok=True)

    def _require_unprivileged(self):
        if os.geteuid() == 0:
            raise ValueError('do not run user-private package operations as root')

    def _lock(self):
        self._require_unprivileged()
        _require_executable_store(self.root)
        self._ensure_dirs()
        fd = os.open(self.root / '.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    def _read_manifest(self, store_id: str) -> dict:
        if not RE_STORE_ID.fullmatch(store_id):
            raise ValueError(f'invalid store_id: {store_id}')
        mfile = self.store_dir / store_id / 'manifest.json'
        raw = _read_regular(mfile, MANIFEST_LIMIT)
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
        return validate_manifest_dict(obj)

    def trust_add(self, key: Path, signer: str, expected_sha256: str) -> dict:
        self._require_unprivileged()
        if not RE_SIGNER.fullmatch(signer) or not RE_SHA256.fullmatch(expected_sha256):
            raise ValueError('Explicit signer and pinned public-key SHA-256 required')
        if not (self.root/'abi').is_file() or self.trust_dir != self.root/'trust':
            raise ValueError('Initialize a private store before adding trust')
        for directory in (self.root, self.trust_dir):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise ValueError('Trust requires private caller-owned directories')
        validate_ed25519_pubkey(Path(key))
        raw = _read_regular(Path(key), MANIFEST_LIMIT)
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ValueError('Public-key fingerprint mismatch')
        lock = self._lock()
        try:
            destination = self.trust_dir/(signer+'.pub.pem')
            exists = os.path.lexists(destination)
            if exists:
                if _read_regular(destination, MANIFEST_LIMIT) != raw:
                    raise ValueError('Signer already pinned to another key; replacement refused')
            else:
                _atomic_write_bytes(destination, raw, mode=0o400)
            return {'signer': signer, 'sha256': expected_sha256, 'already_trusted': exists}
        finally: os.close(lock)

    def verify_installed(self, store_id: str) -> dict:
        if not RE_STORE_ID.fullmatch(store_id):
            raise ValueError(f'invalid store_id: {store_id}')
        obj_dir = self.store_dir / store_id
        if not obj_dir.is_dir() or os.path.islink(obj_dir):
            raise ValueError(f'package not installed: {store_id}')
        mfile = obj_dir / 'manifest.json'
        sfile = obj_dir / 'manifest.sig'
        m_raw = _read_regular(mfile, MANIFEST_LIMIT)
        s_raw = _read_regular(sfile, 64)
        man = json.loads(m_raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
        validate_manifest_dict(man, expect_abi=self.abi, expect_arch=self.arch, expect_role=self.role)
        _rust_verify_file('manifest', mfile, expect_abi=self.abi, expect_arch=self.arch, expect_role=self.role)

        pub_key = self.trust_dir / f"{man['signer']}.pub.pem"
        tmp_base = self.root if self.root.is_dir() and os.access(self.root, os.W_OK) else Path('/tmp')
        _verify_ed25519_sig(m_raw, s_raw, pub_key, tmp_base)

        root_sub = obj_dir / 'root'
        if not root_sub.is_dir() or os.path.islink(root_sub):
            raise ValueError(f'unsafe store payload root: {store_id}')

        expected = {f['path']: f for f in man['files']}
        found = set()
        for base, dirs, files in os.walk(root_sub, followlinks=False):
            base_p = Path(base)
            for d in dirs:
                dp = base_p / d
                if dp.is_symlink():
                    raise ValueError(f'symlink in store: {dp}')
            for fn in files:
                fp = base_p / fn
                if fp.is_symlink():
                    raise ValueError(f'symlink in store: {fp}')
                rel = fp.relative_to(root_sub).as_posix()
                found.add(rel)
                if rel not in expected:
                    raise ValueError(f'unexpected stored file: {rel}')
                spec = expected[rel]
                data = _read_regular(fp, spec['size'])
                if len(data) != spec['size'] or hashlib.sha256(data).hexdigest() != spec['sha256']:
                    raise ValueError(f'stored payload mismatch: {rel}')
                want_mode = 0o555 if spec['executable'] else 0o444
                if stat.S_IMODE(fp.stat().st_mode) != want_mode:
                    raise ValueError(f'stored mode mismatch: {rel}')

        if found != set(expected):
            raise ValueError('stored package missing declared files')
        return man

    def _current_generation_num(self) -> int | None:
        if not os.path.lexists(self.current_link):
            return None
        if not os.path.islink(self.current_link):
            raise ValueError('current pointer is not a symlink')
        target = os.readlink(self.current_link)
        parts = Path(target).parts
        if len(parts) != 2 or parts[0] != 'generations' or not parts[1].isdigit():
            raise ValueError(f'invalid current symlink target: {target}')
        return int(parts[1])

    def _read_generation(self, gen_num: int) -> dict:
        gfile = self.gen_dir / str(gen_num) / 'generation.json'
        raw = _read_regular(gfile, MANIFEST_LIMIT)
        _rust_verify_file('generation', gfile)
        obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
        if obj.get('schema') != GENERATION_SCHEMA or type(obj.get('generation')) is not int:
            raise ValueError('invalid generation metadata')
        return obj

    def _next_generation_num(self) -> int:
        nums = [int(p.name) for p in self.gen_dir.iterdir() if p.is_dir() and p.name.isdigit()] if self.gen_dir.is_dir() else []
        nxt = (max(nums) + 1) if nums else 1
        if nxt > MAX_GENERATIONS:
            raise ValueError('generation limit reached (128)')
        return nxt

    def _atomic_switch_current(self, gen_num: int):
        tmp_name = '.current.tmp.' + secrets.token_hex(8)
        tmp_path = self.root / tmp_name
        os.symlink(f'generations/{gen_num}', tmp_path)
        os.replace(tmp_path, self.current_link)
        _sync_dir(self.root)

    def _commit_generation(self, store_ids: list[str]) -> dict:
        sorted_ids = sorted(set(store_ids))
        manifests = {sid: self.verify_installed(sid) for sid in sorted_ids}

        seen_names = {}
        export_owners = {}
        for sid, man in manifests.items():
            name = man['name']
            if name in seen_names:
                raise ValueError(f'multiple versions active for package {name}')
            seen_names[name] = sid
            for exp in man['exports']:
                if exp in export_owners:
                    raise ValueError(f'export conflict on {exp}: {export_owners[exp]} vs {sid}')
                export_owners[exp] = sid

        next_gen = self._next_generation_num()
        stage_dir = self.gen_dir / f'.stage-{next_gen}-{secrets.token_hex(6)}'
        final_dir = self.gen_dir / str(next_gen)
        stage_dir.mkdir(mode=0o755, parents=True)
        try:
            for exp, sid in export_owners.items():
                link_path = stage_dir / exp
                link_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                target_file = self.store_dir / sid / 'root' / exp
                rel_target = os.path.relpath(target_file, final_dir / Path(exp).parent)
                os.symlink(rel_target, link_path)

            gen_meta = {
                'schema': GENERATION_SCHEMA,
                'generation': next_gen,
                'created_unix': int(time.time()),
                'packages': sorted_ids,
            }
            gfile = stage_dir / 'generation.json'
            _atomic_write_bytes(gfile, (json.dumps(gen_meta, indent=2) + '\n').encode('utf-8'), mode=0o444)
            _rust_verify_file('generation', gfile)
            os.replace(stage_dir, final_dir)
            _sync_dir(self.gen_dir)
            self._atomic_switch_current(next_gen)
            return gen_meta
        except Exception:
            shutil.rmtree(stage_dir, ignore_errors=True)
            raise

    def install(self, pkg_tar: Path, activate: bool = False, *,
                rootfs: Path | str | None = None, libc_path: Path | str | None = None,
                admit: bool | None = None) -> dict:
        lock_fd = self._lock()
        try:
            use_rootfs = self.rootfs if rootfs is None else rootfs
            use_libc = self.libc_path if libc_path is None else libc_path
            use_admit = self.admit if admit is None else admit
            manifest, man_raw, sig_raw, payload_raw = verify_package(
                Path(pkg_tar),
                self.trust_dir,
                expect_abi=self.abi,
                expect_arch=self.arch,
                expect_role=self.role,
                rootfs=use_rootfs,
                libc_path=use_libc,
                admit=use_admit,
            )
            man_sha = hashlib.sha256(man_raw).hexdigest()
            store_id = f"{manifest['name']}-{manifest['version']}-{manifest['payload_sha256'][:12]}"

            # Reject reissued (name, version) with a different manifest
            if self.store_dir.is_dir():
                for existing in self.store_dir.iterdir():
                    if not existing.is_dir() or existing.name.startswith('.tmp-'):
                        continue
                    ex_man = self._read_manifest(existing.name)
                    if ex_man['name'] == manifest['name'] and ex_man['version'] == manifest['version']:
                        if existing.name != store_id:
                            raise ValueError('version already exists with different manifest')
                        ex_sha = hashlib.sha256((existing / 'manifest.json').read_bytes()).hexdigest()
                        if ex_sha != man_sha:
                            raise ValueError('version already exists with different manifest')

            dest_dir = self.store_dir / store_id
            if dest_dir.exists():
                self.verify_installed(store_id)
            else:
                stage = self.store_dir / f'.tmp-{secrets.token_hex(8)}'
                root_sub = stage / 'root'
                root_sub.mkdir(mode=0o755, parents=True)
                file_specs = {f['path']: f for f in manifest['files']}
                try:
                    with _open_gzip_tar(payload_raw) as ptf:
                        for m in ptf.getmembers():
                            target = root_sub / m.name
                            if m.isdir():
                                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                            else:
                                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                                with ptf.extractfile(m) as src_f:
                                    data = src_f.read()
                                mode = 0o555 if file_specs[m.name]['executable'] else 0o444
                                _atomic_write_bytes(target, data, mode=mode)
                    _atomic_write_bytes(stage / 'manifest.json', man_raw, mode=0o444)
                    _atomic_write_bytes(stage / 'manifest.sig', sig_raw, mode=0o444)
                    for base, _, _ in os.walk(stage, topdown=False):
                        _sync_dir(Path(base))
                    os.replace(stage, dest_dir)
                    _sync_dir(self.store_dir)
                except Exception:
                    shutil.rmtree(stage, ignore_errors=True)
                    raise

            gen_meta = None
            if activate:
                cur = self._current_generation_num()
                active_ids = self._read_generation(cur)['packages'] if cur is not None else []
                filtered = [sid for sid in active_ids if self._read_manifest(sid)['name'] != manifest['name']]
                filtered.append(store_id)
                gen_meta = self._commit_generation(filtered)

            return {
                'store_id': store_id,
                'name': manifest['name'],
                'version': manifest['version'],
                'manifest_sha256': man_sha,
                'activated': activate,
                'generation': gen_meta['generation'] if gen_meta else self._current_generation_num(),
            }
        finally:
            os.close(lock_fd)

    def activate(self, store_id: str) -> dict:
        lock_fd = self._lock()
        try:
            man = self.verify_installed(store_id)
            cur = self._current_generation_num()
            active_ids = self._read_generation(cur)['packages'] if cur is not None else []
            filtered = [sid for sid in active_ids if self._read_manifest(sid)['name'] != man['name']]
            filtered.append(store_id)
            return self._commit_generation(filtered)
        finally:
            os.close(lock_fd)

    def deactivate(self, pkg_name: str) -> dict:
        if not RE_NAME.fullmatch(pkg_name):
            raise ValueError('invalid package name')
        lock_fd = self._lock()
        try:
            cur = self._current_generation_num()
            if cur is None:
                raise ValueError('no active generation')
            active_ids = self._read_generation(cur)['packages']
            filtered = [sid for sid in active_ids if self._read_manifest(sid)['name'] != pkg_name]
            if len(filtered) == len(active_ids):
                raise ValueError(f'package not active: {pkg_name}')
            return self._commit_generation(filtered)
        finally:
            os.close(lock_fd)

    def rollback(self, target_gen: int | None = None) -> dict:
        lock_fd = self._lock()
        try:
            cur = self._current_generation_num()
            if cur is None:
                raise ValueError('no active generation to roll back from')
            if target_gen is None:
                if cur <= 1:
                    raise ValueError('no previous generation available for rollback')
                target_gen = cur - 1
            meta = self._read_generation(target_gen)
            new_meta = self._commit_generation(meta['packages'])
            return {
                'rolled_back_from': cur,
                'restored_from_generation': target_gen,
                'generation': new_meta['generation'],
                'packages': new_meta['packages'],
            }
        finally:
            os.close(lock_fd)

    def list_installed(self) -> list[dict]:
        if not self.store_dir.is_dir():
            return []
        cur = self._current_generation_num()
        active_set = set(self._read_generation(cur)['packages']) if cur is not None else set()
        rows = []
        for entry in sorted(self.store_dir.iterdir(), key=lambda p: p.name):
            if not entry.is_dir() or entry.name.startswith('.tmp-'):
                continue
            man = self._read_manifest(entry.name)
            rows.append({
                'store_id': entry.name,
                'name': man['name'],
                'version': man['version'],
                'abi': man['abi'],
                'role': man['role'],
                'category': man['category'],
                'active': entry.name in active_set,
                'exports': man['exports'],
            })
        return rows

    def list_generations(self) -> list[dict]:
        if not self.gen_dir.is_dir():
            return []
        cur = self._current_generation_num()
        rows = []
        nums = sorted(int(p.name) for p in self.gen_dir.iterdir() if p.is_dir() and p.name.isdigit())
        for n in nums:
            meta = self._read_generation(n)
            rows.append({
                'generation': n,
                'active': n == cur,
                'created_unix': meta['created_unix'],
                'packages': meta['packages'],
            })
        return rows

    def install_remote(self, repo_url: str, name: str, *, version: str | None = None,
                       activate: bool = False, rootfs: Path | str | None = None,
                       libc_path: Path | str | None = None, admit: bool | None = None) -> dict:
        self._require_unprivileged()
        _require_executable_store(self.root)
        self._ensure_dirs()
        base_url = _validate_repo_url(repo_url)
        index = fetch_repo_index(base_url)
        entry = _select_repo_package(
            index,
            name,
            version=version,
            expect_abi=self.abi,
            expect_arch=self.arch,
            expect_role=self.role,
        )
        staged_tar = _download_archive_verified(base_url, entry, self.root)
        try:
            res = self.install(
                staged_tar,
                activate=activate,
                rootfs=rootfs,
                libc_path=libc_path,
                admit=admit,
            )
            res['repo_url'] = base_url
            res['file'] = entry['file']
            res['archive_sha256'] = entry['archive_sha256']
            return res
        finally:
            staged_tar.unlink(missing_ok=True)

    def status(self) -> dict:
        cur = self._current_generation_num()
        active_pkgs = self._read_generation(cur)['packages'] if cur is not None else []
        for sid in active_pkgs:
            self.verify_installed(sid)
        return {
            'schema': 'comos.pkg.status.v1',
            'pkg_root': str(self.root),
            'abi': self.abi,
            'arch': self.arch,
            'role': self.role,
            'current_generation': cur,
            'active_packages': active_pkgs,
            'installed_count': len(self.list_installed()),
        }


def _sha256_file_stream(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def build_repo_index(repo_dir: Path, trust_dir: Path, expect_abi=DEFAULT_ABI,
                     expect_arch=DEFAULT_ARCH, expect_role=DEFAULT_ROLE, *,
                     rootfs: Path | str | None = None, libc_path: Path | str | None = None,
                     admit: bool = True) -> dict:
    repo_dir = Path(repo_dir)
    trust_dir = Path(trust_dir)
    if not repo_dir.is_dir():
        raise ValueError('repo_dir must exist')
    packages = []
    for item in sorted(repo_dir.iterdir(), key=lambda p: p.name):
        if not item.name.endswith('.comos-pkg.tar') or not item.is_file():
            continue
        manifest, _, _, _ = verify_package(
            item,
            trust_dir,
            expect_abi=expect_abi,
            expect_arch=expect_arch,
            expect_role=expect_role,
            rootfs=rootfs,
            libc_path=libc_path,
            admit=admit,
        )
        packages.append({
            'file': item.name,
            'archive_sha256': _sha256_file_stream(item),
            'manifest': manifest,
        })
    index = {
        'schema': INDEX_SCHEMA,
        'created_unix': int(time.time()),
        'packages': packages,
    }
    _atomic_write_bytes(repo_dir / 'index.json', (json.dumps(index, indent=2) + '\n').encode('utf-8'), mode=0o644)
    return index


def _validate_repo_url(repo_url: str) -> str:
    if not isinstance(repo_url, str) or not repo_url.strip():
        raise ValueError('repository URL required')
    parsed = urllib.parse.urlsplit(repo_url.strip())
    if parsed.scheme not in ('http', 'https'):
        raise ValueError(f'unsupported repository URL scheme: {parsed.scheme!r} (only http/https allowed)')
    if parsed.scheme == 'https' and _ssl is None:
        raise ValueError('https repository URLs require Python ssl module')
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('credentials in repository URL forbidden')
    if not parsed.hostname:
        raise ValueError('repository URL missing hostname')
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f'invalid repository URL port: {exc}') from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError('repository URL port out of range')
    if parsed.query or parsed.fragment:
        raise ValueError('query/fragment forbidden in base repository URL')
    return repo_url.strip().rstrip('/')


def _version_sort_key(ver: str) -> tuple:
    if '+' in ver or '-' in ver:
        idx = min((ver.find(ch) for ch in ('+', '-') if ch in ver))
        core, suffix = ver[:idx], ver[idx:]
        has_suffix = 0
    else:
        core, suffix = ver, ''
        has_suffix = 1
    nums = tuple(int(p) for p in core.split('.'))
    return (nums, has_suffix, suffix)


def fetch_repo_index(repo_url: str, *, timeout: int = 30) -> dict:
    base = _validate_repo_url(repo_url)
    url = f'{base}/index.json'
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'comos-pkg/1'})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if getattr(resp, 'status', 200) != 200:
                raise ValueError(f'unexpected HTTP status {resp.status} for {url}')
            raw = resp.read(INDEX_LIMIT + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f'HTTP error {exc.code} fetching {url}') from exc
    except urllib.error.URLError as exc:
        raise ValueError(f'Failed to reach repository {url}: {exc.reason}') from exc
    if len(raw) > INDEX_LIMIT:
        raise ValueError('remote index.json exceeds 4 MiB limit')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs)
    if not isinstance(obj, dict) or obj.get('schema') != INDEX_SCHEMA:
        raise ValueError('unsupported remote repository index schema')
    if type(obj.get('created_unix')) is not int or not isinstance(obj.get('packages'), list):
        raise ValueError('malformed remote repository index')
    for entry in obj['packages']:
        if not isinstance(entry, dict):
            raise ValueError('malformed package entry in remote index')
        fname = entry.get('file')
        asha = entry.get('archive_sha256')
        man = entry.get('manifest')
        if not isinstance(fname, str) or not RE_PKG_ARCHIVE.fullmatch(fname):
            raise ValueError(f'invalid archive filename in remote index: {fname!r}')
        if not isinstance(asha, str) or not RE_SHA256.fullmatch(asha):
            raise ValueError(f'invalid archive_sha256 in remote index for {fname}')
        validate_manifest_dict(man)
    return obj


def repo_list(repo_url: str, *, expect_abi=DEFAULT_ABI, expect_arch=DEFAULT_ARCH,
              expect_role=DEFAULT_ROLE) -> dict:
    base = _validate_repo_url(repo_url)
    index = fetch_repo_index(base)
    rows = []
    for entry in index['packages']:
        m = entry['manifest']
        compat = (
            m['abi'] == expect_abi
            and (m['arch'] == 'noarch' or m['arch'] == expect_arch)
            and (m['role'] == 'shared' or m['role'] == expect_role)
        )
        rows.append({
            'name': m['name'],
            'version': m['version'],
            'arch': m['arch'],
            'abi': m['abi'],
            'role': m['role'],
            'category': m['category'],
            'signer': m['signer'],
            'file': entry['file'],
            'archive_sha256': entry['archive_sha256'],
            'payload_bytes': m['payload_bytes'],
            'compatible': compat,
        })
    return {
        'schema': 'comos.pkg.repo.list.v1',
        'repo_url': base,
        'created_unix': index['created_unix'],
        'packages': rows,
    }


def _select_repo_package(index: dict, name: str, *, version: str | None = None,
                         expect_abi=DEFAULT_ABI, expect_arch=DEFAULT_ARCH,
                         expect_role=DEFAULT_ROLE) -> dict:
    if not RE_NAME.fullmatch(name):
        raise ValueError(f'invalid package name: {name}')
    if version is not None and not RE_VERSION.fullmatch(version):
        raise ValueError(f'invalid package version: {version}')
    named = [e for e in index['packages'] if e['manifest']['name'] == name]
    if not named:
        raise ValueError(f'package {name!r} not found in repository index')
    if version is not None:
        named = [e for e in named if e['manifest']['version'] == version]
        if not named:
            raise ValueError(f'package {name!r} version {version!r} not found in repository index')
    compatible = [
        e for e in named
        if e['manifest']['abi'] == expect_abi
        and (e['manifest']['arch'] == 'noarch' or e['manifest']['arch'] == expect_arch)
        and (e['manifest']['role'] == 'shared' or e['manifest']['role'] == expect_role)
    ]
    if not compatible:
        raise ValueError(
            f'package {name!r} has no version compatible with abi={expect_abi} arch={expect_arch} role={expect_role}'
        )
    compatible.sort(key=lambda e: _version_sort_key(e['manifest']['version']))
    return compatible[-1]


def _download_archive_verified(repo_url: str, entry: dict, stage_dir: Path, *, timeout: int = 60) -> Path:
    fname = entry['file']
    if not RE_PKG_ARCHIVE.fullmatch(fname):
        raise ValueError(f'unsafe archive name: {fname}')
    expected_sha = entry['archive_sha256']
    max_archive_bytes = PAYLOAD_LIMIT + 2 * MANIFEST_LIMIT + 64 * 1024
    url = f'{repo_url}/{urllib.parse.quote(fname)}'
    req = urllib.request.Request(url, headers={'User-Agent': 'comos-pkg/1'})

    dir_fd = os.open(stage_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    tmp_name = '.fetch-tmp-' + secrets.token_hex(10)
    tmp_path = stage_dir / tmp_name
    created = False
    try:
        fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=dir_fd,
        )
        created = True
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, 'wb') as out_f:
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    if getattr(resp, 'status', 200) != 200:
                        raise ValueError(f'unexpected HTTP status {resp.status} fetching {fname}')
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > max_archive_bytes:
                            raise ValueError(f'downloaded archive exceeds size limit: {fname}')
                        h.update(chunk)
                        out_f.write(chunk)
            except urllib.error.HTTPError as exc:
                raise ValueError(f'HTTP error {exc.code} fetching {fname}') from exc
            except urllib.error.URLError as exc:
                raise ValueError(f'Failed downloading {fname}: {exc.reason}') from exc
            out_f.flush()
            os.fsync(out_f.fileno())
        actual_sha = h.hexdigest()
        if actual_sha != expected_sha:
            raise ValueError(
                f'archive SHA-256 mismatch for {fname}: expected {expected_sha}, got {actual_sha}'
            )
        created = False
        return tmp_path
    except Exception:
        if created:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except FileNotFoundError:
                pass
        else:
            tmp_path.unlink(missing_ok=True)
        raise
    finally:
        os.close(dir_fd)


def fetch_remote_package(repo_url: str, name: str, dest: Path, trust_dir: Path, *,
                         version: str | None = None, expect_abi=DEFAULT_ABI,
                         expect_arch=DEFAULT_ARCH, expect_role=DEFAULT_ROLE,
                         rootfs: Path | str | None = None, libc_path: Path | str | None = None,
                         admit: bool = True) -> dict:
    base = _validate_repo_url(repo_url)
    dest = Path(dest)
    if os.path.islink(dest):
        raise ValueError('fetch destination must not be a symlink')
    dest.mkdir(mode=0o755, parents=True, exist_ok=True)
    index = fetch_repo_index(base)
    entry = _select_repo_package(
        index,
        name,
        version=version,
        expect_abi=expect_abi,
        expect_arch=expect_arch,
        expect_role=expect_role,
    )
    tmp_path = _download_archive_verified(base, entry, dest)
    final_path = dest / entry['file']
    try:
        manifest, _, _, _ = verify_package(
            tmp_path,
            Path(trust_dir),
            expect_abi=expect_abi,
            expect_arch=expect_arch,
            expect_role=expect_role,
            rootfs=rootfs,
            libc_path=libc_path,
            admit=admit,
        )
        os.replace(tmp_path, final_path)
        _sync_dir(dest)
        return {
            'fetched': True,
            'repo_url': base,
            'package': str(final_path),
            'name': manifest['name'],
            'version': manifest['version'],
            'archive_sha256': entry['archive_sha256'],
            'manifest': manifest,
        }
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
