#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.machinery
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader('pkg_source', str(ROOT / 'foundation/tools/comos-pkg-source'))
spec = importlib.util.spec_from_loader(loader.name, loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)


def result(stdout='', stderr='', rc=0):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=rc)


class SourceTests(unittest.TestCase):
    def test_download_plan_is_acquisition_only(self):
        argv = mod.dnf_plan('tree', '45', ['fedora', 'updates'], '/tmp/acq', True)
        self.assertEqual(argv[0], 'dnf5')
        self.assertIn('download', argv)
        self.assertIn('--resolve', argv)
        self.assertIn('--alldeps', argv)
        self.assertIn('--repo=fedora,updates', argv)
        self.assertNotIn('install', argv)
        self.assertNotIn('--no-gpgchecks', argv)
        self.assertNotIn('--installroot', ' '.join(argv))

    def test_reject_options_urls_and_repo_globs(self):
        for value in ('--installroot=/etc', 'https://example.org/foo.rpm', '../evil', '*'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                mod.dnf_plan(value, '45', ['fedora'], '/tmp/acq')
        with self.assertRaises(ValueError):
            mod.dnf_plan('tree', '45', ['*'], '/tmp/acq')
        with self.assertRaises(ValueError):
            mod.dnf_plan('tree', '45', [], '/tmp/acq')

    def test_inspection_never_promotes_trust(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / 'tree.rpm'; p.write_bytes(b'fixture, not RPM')
            with patch.object(mod, 'command', side_effect=[result('tree\n(none)\n1\n2\nx86_64\n'),
                    result('digests OK'), result('libc.so.6\n'), result('scriptlet text')]) as cmd:
                out = mod.inspect_rpm(p)
            self.assertEqual(out['trust'], 'REVIEW_REQUIRED')
            self.assertEqual(out['compatibility'], 'UNKNOWN')
            self.assertFalse(out['installed'])
            self.assertEqual(out['activation'], 'FORBIDDEN')
            self.assertEqual(len(out['sha256']), 64)
            self.assertEqual(cmd.call_count, 4)

    def test_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / 'real.rpm'; p.write_bytes(b'x')
            link = Path(t) / 'link.rpm'; link.symlink_to(p)
            with self.assertRaises(ValueError):
                mod.inspect_rpm(link)

    def test_no_root(self):
        with patch.object(mod.os, 'geteuid', return_value=0), self.assertRaises(ValueError):
            mod.unprivileged()

    def test_existing_acquisition_not_overwritten(self):
        with tempfile.TemporaryDirectory() as t:
            a = SimpleNamespace(dest=Path(t), name='tree', release='45', repo=['fedora'], dependencies=False)
            with patch.object(mod, 'command') as cmd, self.assertRaises(FileExistsError):
                mod.download(a)
            cmd.assert_not_called()

    def test_download_evidence_is_separate_from_install(self):
        with tempfile.TemporaryDirectory() as t:
            dest = Path(t) / 'acq'
            a = SimpleNamespace(dest=dest, name='tree', release='45', repo=['fedora'], dependencies=True)
            def fake(argv, timeout):
                (dest / 'tree.rpm').write_bytes(b'x')
                return result()
            with patch.object(mod, 'command', side_effect=fake), patch.object(mod, 'inspect_rpm', return_value={'trust':'REVIEW_REQUIRED'}):
                out = mod.download(a)
            self.assertTrue((dest / 'acquisition.json').is_file())
            self.assertEqual(out['activation'], 'FORBIDDEN')
            self.assertFalse(out['installed'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
