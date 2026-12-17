#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Archive/official separation preserves bytes and rejects drift or unsafe paths."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('layout', ROOT/'scripts/comos-pkg-repository-layout.py')
layout = importlib.util.module_from_spec(spec); spec.loader.exec_module(layout)


class Layout(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        for name in ('data/operator', 'data/pkg-repo/trust', 'opt/comos-dev/projects'):
            (self.base/name).mkdir(parents=True)
        self.repo = self.base/'data/pkg-repo'
        self.package = self.repo/'example-0.0.1.comos-pkg.tar'
        self.package.write_bytes(b'preserved experimental fixture')
        key = self.repo/'trust/comos-official-exp01.pub.pem'; key.write_bytes(b'public fixture')
        self.index = (json.dumps({'schema': 'comos.pkg.index.v1', 'packages': [
            {'file': self.package.name, 'archive_sha256': layout.sha(self.package)}]})+'\n').encode()
        (self.repo/'index.json').write_bytes(self.index)
        self.pin = hashlib.sha256(self.index).hexdigest()
        self.addCleanup(patch.stopall)
        patch.object(layout, 'PIN', layout.sha(key)).start()
        patch.object(layout.os, 'sync').start()

    def apply(self):
        return layout.organize(self.base, os.geteuid(), os.getegid(), self.pin)

    def test_archive_empty_catalog_config_and_idempotence(self):
        result = self.apply()
        self.assertEqual(result['state'], 'ORGANIZED')
        self.assertEqual(json.loads((self.repo/'index.json').read_text())['packages'], [])
        archive = self.base/'data/pkg-repo-experimental/exp01'
        self.assertEqual((archive/self.package.name).read_bytes(), b'preserved experimental fixture')
        self.assertEqual((archive/'index.json').read_bytes(), self.index)
        self.assertFalse(self.package.exists())
        self.assertEqual((self.base/'data/operator/.config/comos-pkg/repository.env').read_text(), layout.CONFIG)
        # Reapplying does not empty a subsequent official publication.
        later = b'{"future": "publication"}\n'; (self.repo/'index.json').write_bytes(later)
        self.assertEqual(self.apply()['replay'], 'UNCHANGED')
        self.assertEqual((self.repo/'index.json').read_bytes(), later)
        self.assertEqual((self.base/'data/pkg-repo-staging/validated').stat().st_mode & 0o777, 0o700)

    def test_index_drift_preserves_repository(self):
        (self.repo/'index.json').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'index changed'): self.apply()
        self.assertTrue(self.package.exists())

    def test_symlink_refused_before_changes(self):
        (self.base/'data/pkg-repo-staging').symlink_to(self.base/'opt/comos-dev', target_is_directory=True)
        with self.assertRaisesRegex(ValueError, 'Symlink'): self.apply()
        self.assertEqual((self.repo/'index.json').read_bytes(), self.index)

    def test_failed_removal_restores_catalog(self):
        original = Path.unlink
        def fail(path, *args, **kwargs):
            if path == self.package: raise OSError('injected removal failure')
            return original(path, *args, **kwargs)
        with patch.object(Path, 'unlink', fail):
            with self.assertRaisesRegex(OSError, 'injected'): self.apply()
        self.assertEqual((self.repo/'index.json').read_bytes(), self.index)
        self.assertEqual(self.package.read_bytes(), b'preserved experimental fixture')


if __name__ == '__main__': unittest.main(verbosity=2)
