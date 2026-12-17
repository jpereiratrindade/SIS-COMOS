#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
from pathlib import Path
import tempfile
import unittest
ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('native_sdk', ROOT/'scripts/comos-s-native-sdk.py')
sdk = importlib.util.module_from_spec(spec); spec.loader.exec_module(sdk)


class SDK(unittest.TestCase):
    def source(self, root):
        source = root/'source'; (source/'bin').mkdir(parents=True)
        (source/'README.txt').write_text('x86-64--glibc--stable-2025.08-1\n')
        for name in set(sdk.TOOLS.values()):
            (source/'bin'/(sdk.PREFIX+name)).write_text('test fixture\n')
        return source

    def test_existing_destination_and_wrong_release_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = self.source(root)
            destination = root/'existing'; destination.mkdir()
            sentinel = destination/'keep'; sentinel.write_text('preserve')
            with self.assertRaises(ValueError): sdk.prepare(source, destination)
            self.assertEqual(sentinel.read_text(), 'preserve')
            (source/'README.txt').write_text('different SDK\n')
            with self.assertRaises(ValueError): sdk.prepare(source, root/'new')
            self.assertFalse((root/'new').exists())

    def test_escape_link_and_setuid_refused_before_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = self.source(root)
            link = source/'escape'; link.symlink_to('/etc/passwd')
            with self.assertRaises(ValueError): sdk.prepare(source, root/'new')
            self.assertFalse((root/'new').exists())
            link.unlink()
            (source/'README.txt').chmod(0o4755)
            with self.assertRaises(ValueError): sdk.prepare(source, root/'new')

    def test_preparation_preserves_source_and_never_claims_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); source = self.source(root)
            before = sdk.inventory(source)
            sdk.prepare(source, root/'new')
            self.assertEqual(before, sdk.inventory(source))
            import json
            manifest = json.loads((root/'new/manifest.json').read_text())
            self.assertFalse(manifest['installed'])
            self.assertFalse(manifest['target_compilation_accepted'])
            self.assertTrue((root/'new/bin/g++').is_file())


if __name__ == '__main__': unittest.main(verbosity=2)
