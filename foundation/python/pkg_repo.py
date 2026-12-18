# SPDX-License-Identifier: GPL-3.0-only
"""Read-only HTTP repository server for COMOS-PKG."""
import argparse
import errno
import http.server
import html
import shlex
import json
import os
import pwd
import re
import secrets
import signal
import stat
import sys
import threading
import urllib.parse
from pathlib import Path

HEALTH_SCHEMA = 'comos.pkg.repo.health.v1'
RE_ARCHIVE_PATH = re.compile(r'^/([a-z0-9][a-z0-9._+-]*\.comos-pkg\.tar)$')
RE_PUBKEY_PATH = re.compile(r'^/trust/([a-z0-9._-]{1,64}\.pub\.pem)$')
RE_FORBIDDEN_ESCAPES = re.compile(r'%(?:00|2e|2f|5c)', re.IGNORECASE)
CHUNK_SIZE = 64 * 1024


class RepoHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, *, repo_root: Path, log_stream=None):
        self.repo_root = Path(os.path.realpath(repo_root))
        self.log_stream = log_stream
        self._log_lock = threading.Lock()
        super().__init__(server_address, RequestHandlerClass)
        self.bound_port = self.server_address[1]

    def log_event(self, message: str):
        stream = self.log_stream or sys.stderr
        with self._log_lock:
            try:
                stream.write(message.rstrip('\n') + '\n')
                stream.flush()
            except OSError:
                pass


def _open_safe_regular(repo_root: Path, rel_parts: tuple[str, ...]) -> tuple[int, int]:
    """Open rel_parts under repo_root without following symlinks at any segment."""
    dir_fd = os.open(repo_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for seg in rel_parts[:-1]:
            next_fd = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = next_fd
        file_fd = os.open(
            rel_parts[-1],
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=dir_fd,
        )
    except Exception:
        os.close(dir_fd)
        raise
    os.close(dir_fd)
    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError('non-regular file refused')
        resolved = os.path.realpath(repo_root.joinpath(*rel_parts))
        root_str = str(repo_root)
        if not (resolved.startswith(root_str + os.sep)):
            raise PermissionError('path escapes repo root')
        return file_fd, st.st_size
    except Exception:
        os.close(file_fd)
        raise


def _read_index_summary(repo_root: Path) -> tuple[bool, int]:
    try:
        fd, size = _open_safe_regular(repo_root, ('index.json',))
    except OSError:
        return False, 0
    try:
        if size > 4 * 1024 * 1024:
            return True, 0
        with os.fdopen(fd, 'rb', closefd=False) as f:
            raw = f.read(4 * 1024 * 1024 + 1)
        obj = json.loads(raw.decode('utf-8'))
        pkgs = obj.get('packages')
        return True, len(pkgs) if isinstance(pkgs, list) else 0
    except Exception:
        return True, 0
    finally:
        os.close(fd)


def render_catalog(index: dict) -> bytes:
    """Render untrusted catalog metadata as escaped text, never active markup."""
    esc = lambda value: html.escape(str(value), quote=True)
    packages = index.get('packages')
    if index.get('schema') != 'comos.pkg.index.v1' or not isinstance(packages, list):
        raise ValueError('invalid repository index')
    cards = []
    for entry in packages:
        manifest = entry['manifest']
        name, version = manifest['name'], manifest['version']
        command = ('comos-pkg install-remote http://127.0.0.1:8080 '
                   + shlex.quote(name) + ' --version ' + shlex.quote(version) + ' --activate')
        role = {'shared': 'COMOS-S / COMOS-W', 'server': 'COMOS-S', 'workstation': 'COMOS-W'}.get(manifest['role'], manifest['role'])
        rows = ''.join('<div><dt>'+esc(label)+'</dt><dd>'+esc(value)+'</dd></div>' for label, value in (
            ('Compatibilidade', role), ('Arquitetura', manifest['arch']),
            ('Licença', manifest['license']), ('ABI', manifest['abi'])))
        file = entry['file']
        download = ('<a class="download" href="/'+esc(file)+'">Baixar pacote</a>'
                    if RE_ARCHIVE_PATH.fullmatch('/'+file) else '')
        cards.append('<article><div class="eyebrow">'+esc(manifest['category'])+'</div>'
            '<h2>'+esc(name)+'</h2><p class="version">'+esc(version)+'</p><dl>'+rows+'</dl>'
            '<h3>Instalar no próprio servidor</h3><pre tabindex="0"><code>'+esc(command)+'</code></pre>'
            '<p class="hint">Execute no terminal do COMOS-S. Selecione e copie o comando.</p>'
            '<details><summary>Integridade e proveniência</summary><dl>'
            '<div><dt>Assinante declarado</dt><dd>'+esc(manifest['signer'])+'</dd></div>'
            '<div><dt>SHA-256 do arquivo</dt><dd class="hash">'+esc(entry['archive_sha256'])+'</dd></div>'
            '<div><dt>Arquivo</dt><dd class="hash">'+esc(file)+'</dd></div></dl></details>'+download+'</article>')
    page = '''<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>COMOS-PKG · Catálogo</title>
<style>
:root{color-scheme:dark;--bg:#0b111a;--panel:#141e2b;--line:#2d3d50;--muted:#aebfd1;--accent:#83e7b4}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:#edf4fb;font:1rem/1.6 system-ui,sans-serif}
a{color:var(--accent);text-underline-offset:4px}a:hover{color:white}a:focus-visible,summary:focus-visible,pre:focus-visible{outline:3px solid var(--accent);outline-offset:5px}
header,main,footer{max-width:1140px;margin:auto;padding:28px}header{display:flex;justify-content:space-between;gap:24px;align-items:center;border-bottom:1px solid var(--line)}
.brand{font-weight:750;letter-spacing:.08em}nav{display:flex;gap:24px}h1{font-size:clamp(2.3rem,6vw,4rem);line-height:1.1;letter-spacing:-.04em;margin:16px 0 24px;max-width:760px}
.intro{padding:32px 0}.eyebrow{color:var(--accent);font-size:.875rem;text-transform:uppercase;letter-spacing:.12em;font-weight:650}.intro p{max-width:670px;color:var(--muted)}
.count{border-top:1px solid var(--line);padding:18px 0;color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:24px}
article{padding:30px;background:var(--panel);border:1px solid var(--line);border-radius:16px}h2{font-size:1.8rem;margin:8px 0 0;overflow-wrap:anywhere}.version{color:var(--muted);margin:0 0 24px;font-family:monospace}
dl{margin:20px 0}dl>div{display:grid;grid-template-columns:150px 1fr;gap:12px;margin:10px 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}h3{font-size:1rem;margin:28px 0 12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#090f18;padding:18px;border:1px solid var(--line);border-radius:8px;font-size:.95rem;user-select:all}.hint{color:var(--muted);font-size:.875rem}summary{cursor:pointer;color:var(--accent);padding:12px 0}.hash{font-family:monospace;font-size:.875rem}.download{display:inline-block;margin-top:20px;font-weight:650}
.notice{margin:32px 0;padding:20px;border-left:3px solid var(--accent);color:var(--muted);max-width:850px}footer{color:var(--muted);font-size:.875rem;border-top:1px solid var(--line)}
@media(max-width:560px){header{align-items:flex-start;flex-direction:column}header,main,footer{padding:20px}article{padding:22px}dl>div{grid-template-columns:1fr;gap:0}nav{flex-wrap:wrap}}
</style></head><body><header><a class="brand" href="/">COMOS-PKG</a><nav aria-label="Repositório"><a href="/index.json">Catálogo JSON</a><a href="/healthz">Saúde do serviço</a></nav></header><main>
<section class="intro"><div class="eyebrow">Repositório de software</div><h1>Software para<br>seu COMOS.</h1><p>Consulte versões e compatibilidade. Instale pelo terminal com o COMOS-PKG, usando pacotes versionados e gerações recuperáveis.</p></section>
<div class="count">COUNT</div><section class="grid" aria-label="Pacotes disponíveis">CARDS</section>
<aside class="notice"><strong>Verificação no cliente.</strong> As informações desta página vêm do catálogo. O COMOS-PKG verifica assinatura, hashes e compatibilidade antes de instalar. A chave pública precisa estar fixada por um canal confiável. Baixar um arquivo não instala o pacote.</aside>
</main><footer>COMOS · Distribuição de pacotes · Consulta sem instalação automática</footer></body></html>'''
    content = ''.join(cards) or '<p>Nenhum pacote publicado neste repositório.</p>'
    page = page.replace('COUNT', str(len(cards)) + (' pacote disponível' if len(cards) == 1 else ' pacotes disponíveis'))
    page = page.replace('CARDS', content)
    return page.encode('utf-8')


class RepoRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        self.server.log_event(f'{self.address_string()} - {fmt % args}')

    def _send_json(self, code: int, payload: dict, *, head_only: bool = False, extra_headers: dict | None = None):
        body = (json.dumps(payload, ensure_ascii=True) + '\n').encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Connection', 'close')
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _method_not_allowed(self):
        self._send_json(
            405,
            {'error': 'method not allowed', 'allowed': ['GET', 'HEAD']},
            extra_headers={'Allow': 'GET, HEAD'},
        )

    def do_POST(self):
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_OPTIONS(self):
        self._method_not_allowed()

    def do_TRACE(self):
        self._method_not_allowed()

    def do_CONNECT(self):
        self._method_not_allowed()

    def do_GET(self):
        self._serve(head_only=False)

    def do_HEAD(self):
        self._serve(head_only=True)

    def _validate_raw_path(self) -> str | None:
        raw = self.path
        if not raw or not raw.startswith('/'):
            self._send_json(400, {'error': 'bad request path'})
            return None
        if '?' in raw or '#' in raw:
            self._send_json(400, {'error': 'query/fragment not supported'})
            return None
        if RE_FORBIDDEN_ESCAPES.search(raw):
            self._send_json(403, {'error': 'forbidden path encoding'})
            return None
        try:
            decoded = urllib.parse.unquote(raw, errors='strict')
        except UnicodeDecodeError:
            self._send_json(400, {'error': 'invalid path encoding'})
            return None
        if not decoded.isascii() or any(ord(c) < 0x20 or ord(c) == 0x7f for c in decoded):
            self._send_json(400, {'error': 'control or non-ASCII character in path'})
            return None
        if '\\' in decoded or '//' in decoded or '..' in decoded.split('/'):
            self._send_json(403, {'error': 'path traversal forbidden'})
            return None
        if any(seg.startswith('.') for seg in decoded.split('/') if seg):
            self._send_json(403, {'error': 'dotfile access forbidden'})
            return None
        if decoded.endswith('.key.pem'):
            self._send_json(403, {'error': 'private key access forbidden'})
            return None
        return decoded

    def _serve(self, *, head_only: bool):
        path = self._validate_raw_path()
        if path is None:
            return

        repo_root = self.server.repo_root
        if path in ('/', '/index.html'):
            try:
                fd, size = _open_safe_regular(repo_root, ('index.json',))
                with os.fdopen(fd, 'rb') as stream:
                    if size > 4 * 1024 * 1024:
                        raise ValueError('index too large')
                    index = json.loads(stream.read(4 * 1024 * 1024 + 1))
                body = render_catalog(index)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                self._send_json(503, {'error': 'catalog unavailable'}, head_only=head_only)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.send_header('Connection', 'close')
            self.end_headers()
            if not head_only:
                self.wfile.write(body)
            return
        if path in ('/healthz', '/status'):
            idx_present, pkg_count = _read_index_summary(repo_root)
            self._send_json(
                200,
                {
                    'schema': HEALTH_SCHEMA,
                    'status': 'ok',
                    'root': str(repo_root),
                    'port': self.server.bound_port,
                    'index_present': idx_present,
                    'package_count': pkg_count,
                },
                head_only=head_only,
            )
            return

        rel_parts: tuple[str, ...] | None = None
        content_type = 'application/octet-stream'
        if path == '/index.json':
            rel_parts = ('index.json',)
            content_type = 'application/json; charset=utf-8'
        else:
            m_arch = RE_ARCHIVE_PATH.fullmatch(path)
            if m_arch:
                rel_parts = (m_arch.group(1),)
                content_type = 'application/x-tar'
            else:
                m_pub = RE_PUBKEY_PATH.fullmatch(path)
                if m_pub:
                    rel_parts = ('trust', m_pub.group(1))
                    content_type = 'application/x-pem-file'

        if rel_parts is None:
            self._send_json(404, {'error': 'not found'}, head_only=head_only)
            return

        try:
            fd, size = _open_safe_regular(repo_root, rel_parts)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                self._send_json(404, {'error': 'not found'}, head_only=head_only)
            elif exc.errno in (errno.ELOOP, errno.EACCES, errno.EPERM):
                self._send_json(403, {'error': 'forbidden'}, head_only=head_only)
            else:
                self._send_json(500, {'error': 'internal I/O error'}, head_only=head_only)
            return
        except PermissionError:
            self._send_json(403, {'error': 'forbidden'}, head_only=head_only)
            return

        try:
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(size))
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Cache-Control', 'no-store' if rel_parts == ('index.json',) else 'public, max-age=60')
            self.send_header('Connection', 'close')
            self.end_headers()
            if not head_only:
                while True:
                    chunk = os.read(fd, CHUNK_SIZE)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            os.close(fd)


def create_server(root: Path | str, *, bind: str = '0.0.0.0', port: int = 8080, log_stream=None) -> RepoHTTPServer:
    root_p = Path(root)
    if not root_p.is_dir():
        raise ValueError(f'repository root must be an existing directory: {root}')
    if not (0 <= port <= 65535):
        raise ValueError(f'port out of range: {port}')
    return RepoHTTPServer((bind, port), RepoRequestHandler, repo_root=root_p, log_stream=log_stream)


def _write_pid_file(pid_file: Path):
    pid_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = pid_file.parent / f'.pid-{secrets.token_hex(6)}'
    tmp.write_text(f'{os.getpid()}\n', encoding='ascii')
    os.replace(tmp, pid_file)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog='comos-pkg-repo', description='Read-only HTTP repository server for COMOS-PKG')
    parser.add_argument('--bind', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--root', type=Path, default=Path('/data/pkg-repo'))
    parser.add_argument('--pid-file', type=Path, default=None)
    parser.add_argument('--log-file', type=Path, default=None)
    parser.add_argument('--user', default=None, help='Drop HTTP worker privileges after opening listener/log')
    args = parser.parse_args(argv)

    log_fp = None
    if args.log_file is not None:
        args.log_file.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        log_fp = args.log_file.open('a', encoding='utf-8')

    try:
        server = create_server(args.root, bind=args.bind, port=args.port, log_stream=log_fp)
    except (OSError, ValueError) as exc:
        print(f'comos-pkg-repo: {exc}', file=sys.stderr)
        if log_fp is not None:
            log_fp.close()
        return 1

    if args.pid_file is not None:
        _write_pid_file(args.pid_file)

    if args.user is not None:
        account = pwd.getpwnam(args.user)
        if account.pw_uid == 0:
            raise ValueError('HTTP worker account must be unprivileged')
        if os.geteuid() == 0:
            os.setgroups([])
            os.setgid(account.pw_gid)
            os.setuid(account.pw_uid)
        elif os.geteuid() != account.pw_uid:
            raise ValueError('Cannot select another worker account without root')

    stop_event = threading.Event()

    def _handle_signal(_signum, _frame):
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    prev_term = signal.signal(signal.SIGTERM, _handle_signal)
    prev_int = signal.signal(signal.SIGINT, _handle_signal)

    server.log_event(f'comos-pkg-repo listening on {args.bind}:{server.bound_port} serving {server.repo_root}')
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        server.server_close()
        if args.pid_file is not None:
            try:
                args.pid_file.unlink(missing_ok=True)
            except PermissionError:
                pass  # Root-owned init supervises/removes its pidfile after dropping UID.
        if log_fp is not None:
            log_fp.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
