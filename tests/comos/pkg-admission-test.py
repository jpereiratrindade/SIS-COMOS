#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""M4 tests for F3.2: ELF+GLIBC admission, pure-Python ELF64 fallback, and comos-pkg-source pipeline."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'foundation/python'))

import elf_closure
import pkg_manager

TARGET_ROOTFS = ROOT / 'output/comos-s-usb-test-exp01/target'
NANO_SRC = ROOT / 'build/comos-pkg-nano-src'
CDK_BUILD_SH = ROOT / 'foundation/scripts/comos-pkg-build-cdk.sh'
COMOS_PKG = ROOT / 'foundation/tools/comos-pkg'
COMOS_PKG_SOURCE = ROOT / 'foundation/tools/comos-pkg-source'


def _copy_nano_src(dst: Path):
    shutil.copytree(NANO_SRC, dst)


def _patch_bytes_exact(path: Path, old: bytes, new: bytes):
    assert len(old) == len(new), f'Length mismatch {len(old)} != {len(new)}'
    data = path.read_bytes()
    assert old in data, f'Pattern {old!r} not found in {path}'
    path.write_bytes(data.replace(old, new, 1))


def _strip_pt_interp(path: Path):
    data = bytearray(path.read_bytes())
    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from('<HH', data, 54)
    changed = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from('<I', data, off)[0]
        if p_type == elf_closure.PT_INTERP:
            struct.pack_into('<I', data, off, 0)  # PT_NULL
            changed = True
    assert changed, 'PT_INTERP not found'
    path.write_bytes(bytes(data))


class AdmissionTests(unittest.TestCase):
    @unittest.skipUnless(TARGET_ROOTFS.is_dir() and NANO_SRC.is_dir(), 'target rootfs or nano-src fixture absent')
    def test_nano_payload_admitted_and_fallback_parity(self):
        report = elf_closure.admit_payload(NANO_SRC, rootfs=TARGET_ROOTFS)
        self.assertTrue(report['admitted'])
        self.assertEqual(report['elf_count'], 4)
        self.assertEqual(report['violations'], [])

        # Simulate unmounted toolchain wrapper / absent readelf -> pure-Python ELF64 fallback
        with tempfile.TemporaryDirectory() as td:
            wrapper = Path(td) / 'readelf'
            wrapper.write_text('#!/bin/sh\nexit 127\n', encoding='utf-8')
            wrapper.chmod(0o755)
            with patch.object(elf_closure, '_find_readelf_candidates', return_value=[str(wrapper)]):
                fb_report = elf_closure.admit_payload(NANO_SRC, rootfs=TARGET_ROOTFS)
            self.assertTrue(fb_report['admitted'])
            self.assertEqual(fb_report['elf_count'], 4)
            self.assertTrue(all(f['inspector'] == 'python-elf64' for f in fb_report['files']))

            with patch.object(elf_closure, '_find_readelf_candidates', return_value=[]):
                fb2 = elf_closure.admit_payload(NANO_SRC, rootfs=TARGET_ROOTFS)
            self.assertTrue(fb2['admitted'])

    def test_noarch_payload_admitted_without_rootfs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys = root / 'keys'
            out_dir = root / 'repo'
            pkg_manager.keygen('lab-test', keys)
            subprocess.run(
                [str(CDK_BUILD_SH), '0.2.0', 'lab-test', str(keys / 'lab-test.key.pem'), str(out_dir)],
                check=True,
                capture_output=True,
                text=True,
            )
            tar_path = out_dir / 'comos-cdk-core-0.2.0.comos-pkg.tar'
            self.assertTrue(tar_path.is_file())
            man, _, _, _ = pkg_manager.verify_package(tar_path, keys)
            self.assertEqual(man['arch'], 'noarch')

    @unittest.skipUnless(NANO_SRC.is_dir(), 'nano-src fixture absent')
    def test_elf_payload_without_rootfs_fails_closed_on_host(self):
        if Path('/etc/comos/profile.conf').is_file():
            self.skipTest('running on target SIS-COMOS where / is valid rootfs')
        with patch.dict(os.environ, {'COMOS_PKG_ROOTFS': ''}):
            with self.assertRaises(elf_closure.AdmissionError):
                elf_closure.admit_payload(NANO_SRC)

    @unittest.skipUnless(TARGET_ROOTFS.is_dir() and NANO_SRC.is_dir(), 'target rootfs or nano-src fixture absent')
    def test_negative_elf_and_glibc_rejections(self):
        cases = [
            ('glibc_2_99', lambda s: _patch_bytes_exact(s / 'libexec/nano.bin', b'GLIBC_2.38\x00', b'GLIBC_2.99\x00'), 'GLIBC_2.99'),
            ('glibc_private', lambda s: _patch_bytes_exact(s / 'libexec/nano.bin', b'GLIBC_ABI_DT_RELR\x00', b'GLIBC_PRIVATE\x00\x00\x00\x00\x00'), 'GLIBC_PRIVATE'),
            ('missing_needed', lambda s: _patch_bytes_exact(s / 'libexec/nano.bin', b'libmagic.so.1\x00', b'libbogus.so.9\x00'), 'missing runtime library libbogus.so.9'),
            ('wrong_arch_aarch64', lambda s: _patch_bytes_exact(s / 'libexec/nano.bin', struct.pack('<HH', 3, 62), struct.pack('<HH', 3, 183)), 'EM_X86_64 required'),
            ('wrong_pt_interp', lambda s: _patch_bytes_exact(s / 'libexec/nano.bin', b'/lib64/ld-linux-x86-64.so.2\x00', b'/lib/ld-linux-bad.so.2\x00\x00\x00\x00\x00\x00'), 'PT_INTERP'),
            ('missing_pt_interp_pie', lambda s: _strip_pt_interp(s / 'libexec/nano.bin'), 'PIE executable missing PT_INTERP'),
        ]
        for label, mutator, expected_text in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                src = Path(td) / 'src'
                _copy_nano_src(src)
                mutator(src)

                with self.assertRaises(elf_closure.AdmissionError) as ctx:
                    elf_closure.admit_payload(src, rootfs=TARGET_ROOTFS)
                self.assertIn(expected_text, str(ctx.exception))
                self.assertFalse(ctx.exception.report['admitted'])

                # Verify pure-Python fallback also rejects the exact same cases
                with patch.object(elf_closure, '_find_readelf_candidates', return_value=[]):
                    with self.assertRaises(elf_closure.AdmissionError) as fb_ctx:
                        elf_closure.admit_payload(src, rootfs=TARGET_ROOTFS)
                    self.assertIn(expected_text, str(fb_ctx.exception))

                # CLI admit-check exits non-zero and outputs structured JSON on stderr
                proc = subprocess.run(
                    ['python3', '-B', str(COMOS_PKG), 'admit-check', str(src), '--rootfs', str(TARGET_ROOTFS)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(expected_text, proc.stderr)
                self.assertIn('"admitted": false', proc.stderr)

    @unittest.skipUnless(TARGET_ROOTFS.is_dir() and NANO_SRC.is_dir(), 'target rootfs or nano-src fixture absent')
    def test_runpath_escape_rejected(self):
        gcc = shutil.which('gcc')
        if not gcc:
            self.skipTest('gcc unavailable to compile RUNPATH escape fixture')
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            c_file = root / 'hello.c'
            c_file.write_text('int main(void) { return 0; }\n', encoding='utf-8')
            src = root / 'payload'
            (src / 'bin').mkdir(parents=True)
            subprocess.run(
                [gcc, str(c_file), '-Wl,-rpath,$ORIGIN/../../outside', '-o', str(src / 'bin/hello')],
                check=True,
                capture_output=True,
            )
            with self.assertRaises(elf_closure.AdmissionError) as ctx:
                elf_closure.admit_payload(src, rootfs=TARGET_ROOTFS)
            self.assertIn('escapes package root', str(ctx.exception))

    @unittest.skipUnless(TARGET_ROOTFS.is_dir() and NANO_SRC.is_dir(), 'target rootfs or nano-src fixture absent')
    def test_pack_verify_repo_index_install_enforce_admission(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys = root / 'keys'
            pkg_manager.keygen('lab-test', keys)
            src = root / 'src'
            _copy_nano_src(src)
            meta = {
                'name': 'nano',
                'version': '8.3.1-fc42',
                'arch': 'x86_64',
                'abi': 'comos-abi-1',
                'role': 'shared',
                'category': 'tool',
                'license': 'GPL-3.0-or-later',
                'signer': 'lab-test',
                'dependencies': [],
                'exports': ['bin/nano'],
            }
            out_tar = root / 'repo/nano-8.3.1-fc42.comos-pkg.tar'

            # Valid pack + verify + repo-index + install passes
            res = pkg_manager.pack_package(meta, src, keys / 'lab-test.key.pem', out_tar, rootfs=TARGET_ROOTFS)
            self.assertEqual(res['name'], 'nano')
            pkg_manager.verify_package(out_tar, keys, rootfs=TARGET_ROOTFS)
            idx = pkg_manager.build_repo_index(root / 'repo', keys, rootfs=TARGET_ROOTFS)
            self.assertEqual(len(idx['packages']), 1)

            store_root = root / 'store'
            pkg_manager.init_store(store_root, keys / 'lab-test.pub.pem', 'lab-test')
            store = pkg_manager.PkgStore(store_root, trust_dir=keys, rootfs=TARGET_ROOTFS)
            inst = store.install(out_tar, activate=True)
            self.assertTrue(inst['activated'])

            # Mutated GLIBC_2.99 fails pack
            bad_src = root / 'bad-src'
            _copy_nano_src(bad_src)
            _patch_bytes_exact(bad_src / 'libexec/nano.bin', b'GLIBC_2.38\x00', b'GLIBC_2.99\x00')
            bad_tar = root / 'bad-repo/nano-bad-8.3.1.comos-pkg.tar'
            with self.assertRaises(elf_closure.AdmissionError):
                pkg_manager.pack_package(meta, bad_src, keys / 'lab-test.key.pem', bad_tar, rootfs=TARGET_ROOTFS)
            self.assertFalse(bad_tar.exists())

            # Even if packed with admit=False (e.g., older/rogue signer), verify/repo-index/install reject it!
            pkg_manager.pack_package(meta, bad_src, keys / 'lab-test.key.pem', bad_tar, admit=False)
            with self.assertRaises(elf_closure.AdmissionError):
                pkg_manager.verify_package(bad_tar, keys, rootfs=TARGET_ROOTFS)
            with self.assertRaises(elf_closure.AdmissionError):
                pkg_manager.build_repo_index(root / 'bad-repo', keys, rootfs=TARGET_ROOTFS)
            with self.assertRaises(elf_closure.AdmissionError):
                store.install(bad_tar, activate=True)

    @unittest.skipUnless(
        TARGET_ROOTFS.is_dir()
        and (ROOT / 'build/comos-pkg-test-nano/acquisition.json').is_file()
        and (ROOT / 'build/comos-pkg-test-filelibs/acquisition.json').is_file()
        and (ROOT / 'build/comos-pkg-test-ncurses/ncurses-libs-6.5-5.20250125.fc42.x86_64.rpm').is_file(),
        'Fedora 42 RPM fixtures or target rootfs absent',
    )
    def test_comos_pkg_source_stage_and_pipeline_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            keys = root / 'keys'
            pkg_manager.keygen('lab-test', keys)
            repo_dir = root / 'repo'
            trust_dir = root / 'trust'
            trust_dir.mkdir()
            shutil.copy2(keys / 'lab-test.pub.pem', trust_dir / 'lab-test.pub.pem')
            out_tar = repo_dir / 'nano-8.3.3-fc42.comos-pkg.tar'

            proc = subprocess.run(
                [
                    'python3', '-B', str(COMOS_PKG_SOURCE), 'pipeline',
                    '--acq-dir', str(ROOT / 'build/comos-pkg-test-nano'),
                    '--acq-dir', str(ROOT / 'build/comos-pkg-test-filelibs'),
                    '--acq-dir', str(ROOT / 'build/comos-pkg-test-ncurses'),
                    '--name', 'nano',
                    '--version', '8.3.3-fc42',
                    '--signer', 'lab-test',
                    '--export', 'bin/nano',
                    '--key', str(keys / 'lab-test.key.pem'),
                    '--out', str(out_tar),
                    '--rootfs', str(TARGET_ROOTFS),
                    '--repo-dir', str(repo_dir),
                    '--trust-dir', str(trust_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            result = json.loads(proc.stdout)
            self.assertEqual(result['schema'], 'comos.pkg.pipeline.v1')
            self.assertTrue(result['admission']['admitted'])
            self.assertEqual(result['admission']['elf_count'], 24)
            self.assertEqual(len(result['repo_index']['packages']), 1)
            self.assertTrue((repo_dir / 'index.json').is_file())

            # Negative pipeline check: invalid GLIBC_2.99 staged dir fails BEFORE creating out_tar or index.json
            bad_src = root / 'bad-src'
            _copy_nano_src(bad_src)
            _patch_bytes_exact(bad_src / 'libexec/nano.bin', b'GLIBC_2.38\x00', b'GLIBC_2.99\x00')
            bad_repo = root / 'bad-repo'
            bad_out = bad_repo / 'nano-bad-8.3.3.comos-pkg.tar'
            bad_proc = subprocess.run(
                [
                    'python3', '-B', str(COMOS_PKG_SOURCE), 'pipeline',
                    '--src', str(bad_src),
                    '--name', 'nano',
                    '--version', '8.3.3-fc42',
                    '--signer', 'lab-test',
                    '--export', 'bin/nano',
                    '--key', str(keys / 'lab-test.key.pem'),
                    '--out', str(bad_out),
                    '--rootfs', str(TARGET_ROOTFS),
                    '--repo-dir', str(bad_repo),
                    '--trust-dir', str(trust_dir),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn('GLIBC_2.99', bad_proc.stderr)
            self.assertFalse(bad_out.exists())
            self.assertFalse((bad_repo / 'index.json').exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
