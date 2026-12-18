#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""M4 tests for F3.3/F3.4: comos-pkg-repo HTTP server and comos-pkg remote client."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'foundation/python'))

import pkg_manager
import pkg_repo

TARGET_ROOTFS = ROOT / 'output/comos-s-usb-test-exp01/target'
NANO_SRC = ROOT / 'build/comos-pkg-nano-src'
CDK_BUILD_SH = ROOT / 'foundation/scripts/comos-pkg-build-cdk.sh'
COMOS_PKG = ROOT / 'foundation/tools/comos-pkg'
COMOS_PKG_REPO = ROOT / 'foundation/tools/comos-pkg-repo'


def _http_get(url: str, method: str = 'GET'):
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, dict(exc.headers), exc.read()
        finally:
            exc.close()


class RepoServerAndClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls._tmp.name)
        cls.keys = cls.work / 'keys'
        cls.repo_dir = cls.work / 'repo'
        cls.repo_dir.mkdir(mode=0o755)
        (cls.repo_dir / 'trust').mkdir(mode=0o755)

        pkg_manager.keygen('lab-repo', cls.keys)
        shutil.copy2(cls.keys / 'lab-repo.pub.pem', cls.repo_dir / 'trust/lab-repo.pub.pem')
        # Plant a private key & dotfile in repo_dir to verify server refuses serving them
        shutil.copy2(cls.keys / 'lab-repo.key.pem', cls.repo_dir / 'trust/lab-repo.key.pem')
        (cls.repo_dir / '.hidden').write_text('secret\n', encoding='utf-8')

        # Build comos-cdk-core (noarch)
        subprocess.run(
            [str(CDK_BUILD_SH), '0.1.0', 'lab-repo', str(cls.keys / 'lab-repo.key.pem'), str(cls.repo_dir)],
            check=True,
            capture_output=True,
        )

        # Build nano (x86_64 ELF) if fixture & target rootfs present
        cls.has_nano = TARGET_ROOTFS.is_dir() and NANO_SRC.is_dir()
        if cls.has_nano:
            nano_meta = {
                'name': 'nano',
                'version': '8.3.1-fc42',
                'arch': 'x86_64',
                'abi': 'comos-abi-1',
                'role': 'shared',
                'category': 'tool',
                'license': 'GPL-3.0-or-later',
                'signer': 'lab-repo',
                'dependencies': [],
                'exports': ['bin/nano'],
            }
            pkg_manager.pack_package(
                nano_meta,
                NANO_SRC,
                cls.keys / 'lab-repo.key.pem',
                cls.repo_dir / 'nano-8.3.1-fc42.comos-pkg.tar',
                rootfs=TARGET_ROOTFS,
            )

        cls.index = pkg_manager.build_repo_index(
            cls.repo_dir,
            cls.repo_dir / 'trust',
            rootfs=TARGET_ROOTFS if cls.has_nano else None,
        )
        # Plant a symlink escaping repo root after indexing to verify HTTP server rejects symlinks
        (cls.repo_dir / 'escape.comos-pkg.tar').symlink_to('/etc/passwd')

        cls.server = pkg_repo.create_server(cls.repo_dir, bind='127.0.0.1', port=0)
        cls.port = cls.server.bound_port
        cls.base_url = f'http://127.0.0.1:{cls.port}'
        cls.thread = threading.Thread(target=cls.server.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls._tmp.cleanup()

    def test_health_index_head_and_static_serving(self):
        code, headers, body = _http_get(f'{self.base_url}/healthz')
        self.assertEqual(code, 200)
        health = json.loads(body.decode('utf-8'))
        self.assertEqual(health['schema'], 'comos.pkg.repo.health.v1')
        self.assertEqual(health['status'], 'ok')
        self.assertTrue(health['index_present'])
        self.assertEqual(health['package_count'], len(self.index['packages']))

        code, headers, body = _http_get(f'{self.base_url}/index.json', method='HEAD')
        self.assertEqual(code, 200)
        self.assertEqual(body, b'')
        self.assertGreater(int(headers['Content-Length']), 0)

        code, _, body = _http_get(f'{self.base_url}/trust/lab-repo.pub.pem')
        self.assertEqual(code, 200)
        self.assertIn(b'BEGIN PUBLIC KEY', body)

    def test_human_catalog_preserves_json_and_escapes_metadata(self):
        code, headers, body = _http_get(f'{self.base_url}/')
        self.assertEqual(code, 200)
        self.assertIn('text/html', headers['Content-Type'])
        self.assertIn("default-src 'none'", headers['Content-Security-Policy'])
        self.assertIn(b'comos-cdk-core', body)
        self.assertIn(b'comos-pkg install-remote', body)
        _, head, empty = _http_get(f'{self.base_url}/', method='HEAD')
        self.assertEqual(empty, b'')
        self.assertEqual(head['Content-Length'], headers['Content-Length'])
        code, _, alias = _http_get(f'{self.base_url}/index.html')
        self.assertEqual((code, alias), (200, body))
        _, _, raw = _http_get(f'{self.base_url}/index.json')
        self.assertEqual(json.loads(raw), self.index)
        hostile = json.loads(json.dumps(self.index))
        hostile['packages'][0]['manifest']['name'] = '<script>alert(1)</script>'
        hostile['packages'][0]['file'] = 'javascript:alert(1)'
        rendered = pkg_repo.render_catalog(hostile)
        self.assertNotIn(b'<script>', rendered)
        self.assertIn(b'&lt;script&gt;', rendered)
        self.assertNotIn(b'href="/javascript:', rendered)
        self.assertIn(b'Nenhum pacote', pkg_repo.render_catalog(dict(schema='comos.pkg.index.v1', packages=[])))

    def test_security_rejects_methods_traversal_symlinks_and_keys(self):
        for method in ('POST', 'PUT', 'DELETE', 'PATCH'):
            code, headers, _ = _http_get(f'{self.base_url}/index.json', method=method)
            self.assertEqual(code, 405)
            self.assertIn('GET', headers.get('Allow', ''))

        for bad_path in (
            '/trust/',
            '/../etc/passwd',
            '/%2e%2e/etc/passwd',
            '/trust/..%2f..%2fetc/passwd',
            '/nano.comos-pkg.tar?x=1',
            '/foo%00.comos-pkg.tar',
        ):
            code, _, _ = _http_get(f'{self.base_url}{bad_path}')
            self.assertIn(code, (400, 403, 404), f'unexpected code {code} for {bad_path}')

        for forbidden_path in (
            '/.hidden',
            '/trust/lab-repo.key.pem',
            '/escape.comos-pkg.tar',
        ):
            code, _, _ = _http_get(f'{self.base_url}{forbidden_path}')
            self.assertEqual(code, 403, f'expected 403 for {forbidden_path}, got {code}')

    def test_remote_repo_list_fetch_and_install_activate(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            trust_dir = td_p / 'trust'
            trust_dir.mkdir()
            shutil.copy2(self.keys / 'lab-repo.pub.pem', trust_dir / 'lab-repo.pub.pem')

            proc_list = subprocess.run(
                ['python3', '-B', str(COMOS_PKG), 'repo-list', self.base_url],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_list.returncode, 0, proc_list.stderr)
            listed = json.loads(proc_list.stdout)
            names = {p['name'] for p in listed['packages']}
            self.assertIn('comos-cdk-core', names)

            fetch_dir = td_p / 'fetched'
            proc_fetch = subprocess.run(
                [
                    'python3', '-B', str(COMOS_PKG), 'fetch', self.base_url, 'comos-cdk-core',
                    '--dest', str(fetch_dir), '--trust-dir', str(trust_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_fetch.returncode, 0, proc_fetch.stderr)
            self.assertTrue((fetch_dir / 'comos-cdk-core-0.1.0.comos-pkg.tar').is_file())

            store_root = td_p / 'store'
            pkg_manager.init_store(store_root, self.keys / 'lab-repo.pub.pem', 'lab-repo')
            proc_inst = subprocess.run(
                [
                    'python3', '-B', str(COMOS_PKG), 'install-remote', self.base_url, 'comos-cdk-core',
                    '--pkg-root', str(store_root), '--activate',
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_inst.returncode, 0, proc_inst.stderr)
            self.assertTrue((store_root / 'current/bin/comos-cdk-ext').is_file())

            if self.has_nano:
                proc_nano = subprocess.run(
                    [
                        'python3', '-B', str(COMOS_PKG), 'install-remote', self.base_url, 'nano',
                        '--pkg-root', str(store_root), '--rootfs', str(TARGET_ROOTFS), '--activate',
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc_nano.returncode, 0, proc_nano.stderr)
                self.assertTrue((store_root / 'current/bin/nano').is_file())

    def test_client_rejects_bad_urls_sha_sig_and_unadmitted_elf(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            store_root = td_p / 'store'
            pkg_manager.init_store(store_root, self.keys / 'lab-repo.pub.pem', 'lab-repo')
            store = pkg_manager.PkgStore(store_root)

            for bad_url in ('file:///tmp/repo', 'http://user:pass@127.0.0.1:8080', 'http://127.0.0.1:8080?x=1'):
                with self.assertRaises(ValueError):
                    pkg_manager.repo_list(bad_url)

            # Separate mini repo to test tampering without disturbing class repo
            t_repo = td_p / 'tamper-repo'
            t_repo.mkdir()
            shutil.copy2(self.repo_dir / 'comos-cdk-core-0.1.0.comos-pkg.tar', t_repo / 'comos-cdk-core-0.1.0.comos-pkg.tar')
            idx = pkg_manager.build_repo_index(t_repo, self.repo_dir / 'trust')

            srv = pkg_repo.create_server(t_repo, bind='127.0.0.1', port=0)
            th = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': 0.1}, daemon=True)
            th.start()
            try:
                t_url = f'http://127.0.0.1:{srv.bound_port}'
                # 1) Corrupt archive bytes while index.json keeps old sha256
                tar_p = t_repo / 'comos-cdk-core-0.1.0.comos-pkg.tar'
                orig_bytes = tar_p.read_bytes()
                tar_p.write_bytes(orig_bytes[:-4] + b'XXXX')
                with self.assertRaisesRegex(ValueError, 'archive SHA-256 mismatch'):
                    store.install_remote(t_url, 'comos-cdk-core', activate=True)
                self.assertEqual(store.list_installed(), [])

                # 2) Valid sha256 in index.json, but corrupted/untrusted signature
                tar_p.write_bytes(orig_bytes)
                rogue_keys = td_p / 'rogue-keys'
                pkg_manager.keygen('rogue', rogue_keys)
                src = td_p / 'rogue-src'
                (src / 'bin').mkdir(parents=True)
                (src / 'bin/tool').write_text('#!/bin/sh\necho ok\n', encoding='utf-8')
                (src / 'bin/tool').chmod(0o755)
                rogue_meta = {
                    'name': 'rogue-tool',
                    'version': '1.0.0',
                    'arch': 'noarch',
                    'abi': 'comos-abi-1',
                    'role': 'shared',
                    'category': 'tool',
                    'license': 'MIT',
                    'signer': 'rogue',
                    'dependencies': [],
                    'exports': ['bin/tool'],
                }
                rogue_tar = t_repo / 'rogue-tool-1.0.0.comos-pkg.tar'
                pkg_manager.pack_package(rogue_meta, src, rogue_keys / 'rogue.key.pem', rogue_tar)
                # Build index trusting rogue temporarily, then serve against client store that only trusts lab-repo
                shutil.copy2(self.keys / 'lab-repo.pub.pem', rogue_keys / 'lab-repo.pub.pem')
                pkg_manager.build_repo_index(t_repo, rogue_keys)
                with self.assertRaises(ValueError):
                    store.install_remote(t_url, 'rogue-tool', activate=True)
                self.assertEqual(store.list_installed(), [])

                # 3) Validly signed by trusted lab-repo, valid sha256 in index, but invalid GLIBC_2.99 ELF
                if self.has_nano:
                    bad_elf_src = td_p / 'bad-elf-src'
                    shutil.copytree(NANO_SRC, bad_elf_src)
                    bin_p = bad_elf_src / 'libexec/nano.bin'
                    bin_p.write_bytes(bin_p.read_bytes().replace(b'GLIBC_2.38\x00', b'GLIBC_2.99\x00', 1))
                    bad_meta = {
                        'name': 'nano-bad',
                        'version': '8.3.1',
                        'arch': 'x86_64',
                        'abi': 'comos-abi-1',
                        'role': 'shared',
                        'category': 'tool',
                        'license': 'GPL-3.0-or-later',
                        'signer': 'lab-repo',
                        'dependencies': [],
                        'exports': ['bin/nano'],
                    }
                    bad_tar = t_repo / 'nano-bad-8.3.1.comos-pkg.tar'
                    pkg_manager.pack_package(bad_meta, bad_elf_src, self.keys / 'lab-repo.key.pem', bad_tar, admit=False)
                    rogue_tar.unlink()
                    pkg_manager.build_repo_index(t_repo, self.repo_dir / 'trust', admit=False)
                    with self.assertRaisesRegex(ValueError, 'GLIBC_2.99'):
                        store.install_remote(t_url, 'nano-bad', activate=True, rootfs=TARGET_ROOTFS)
                    self.assertEqual(store.list_installed(), [])
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=5)

    def test_repo_cli_pidfile_and_init_script_syntax(self):
        sh = subprocess.run(['sh', '-n', str(ROOT / 'package/comos-pkg/S60comos-pkg-repo')], capture_output=True, text=True)
        self.assertEqual(sh.returncode, 0, sh.stderr)

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            pid_file = td_p / 'repo.pid'
            log_file = td_p / 'repo.log'
            proc = subprocess.Popen(
                [
                    'python3', '-B', str(COMOS_PKG_REPO),
                    '--bind', '127.0.0.1', '--port', '0',
                    '--root', str(self.repo_dir),
                    '--pid-file', str(pid_file),
                    '--log-file', str(log_file),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if pid_file.is_file() and log_file.is_file() and 'listening on' in log_file.read_text():
                        break
                    time.sleep(0.05)
                self.assertTrue(pid_file.is_file())
                self.assertEqual(int(pid_file.read_text().strip()), proc.pid)
            finally:
                proc.terminate()
                rc = proc.wait(timeout=5)
                proc.stdout.close()
                proc.stderr.close()
                self.assertEqual(rc, 0)
            self.assertFalse(pid_file.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
