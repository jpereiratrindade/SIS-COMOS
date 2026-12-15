#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import copy
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('build_state', ROOT/'foundation/python/build_state.py')
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)


class BuildState(unittest.TestCase):
    def setUp(self):
        self.base = {'schema': state.SCHEMA, 'profile': 'test', 'identity': {'pin': 'one'},
                     'groups': {'boundary': {'config': 'one'}, 'graph': {}, 'image': {}}}

    def test_incremental_and_fail_closed(self):
        self.assertEqual(state.plan(None, None, self.base)['action'], 'configure')
        self.assertEqual(state.plan(self.base, None, self.base)['action'], 'build')
        self.assertEqual(state.plan(self.base, self.base, self.base)['action'], 'none')
        for group, action in [('boundary', 'fresh-output'), ('graph', 'graph'), ('image', 'image')]:
            current = copy.deepcopy(self.base)
            current['groups'][group]['new'] = 'input'
            self.assertEqual(state.plan(self.base, self.base, current)['action'], action)
        current = copy.deepcopy(self.base)
        current['identity']['pin'] = 'two'
        self.assertEqual(state.plan(self.base, self.base, current)['action'], 'fresh-output')

    def test_untracked_deletion_mode_and_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(['git', 'init', '-q', str(root)], check=True)
            tracked = root/'tracked'; tracked.write_text('one')
            subprocess.run(['git', '-C', str(root), 'add', 'tracked'], check=True)
            extra = root/'extra'; extra.write_text('new')
            (root/'link').symlink_to('/not-a-source-file')
            first = state.inventory(root, ['*'])
            self.assertIn('extra', first)
            self.assertEqual(first['link'], {'link': '/not-a-source-file'})
            extra.chmod(0o755)
            self.assertNotEqual(first['extra'], state.inventory(root, ['*'])['extra'])
            tracked.unlink()
            self.assertEqual(state.inventory(root, ['*'])['tracked'], {'missing': True})


if __name__ == '__main__':
    unittest.main(verbosity=2)
