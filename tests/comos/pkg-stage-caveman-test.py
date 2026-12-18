#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('stage_caveman', ROOT/'scripts/comos-pkg-stage-caveman.py')
stage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage)


class StageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.repo = self.base/'repo'
        self.repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(self.repo), *args]).decode().strip()
        git('init', '-q')
        (self.repo/'src').mkdir()
        (self.repo/'src/caveman.py').write_text('import technical, sys\nsys.stdout.write(sys.stdin.read())\n')
        (self.repo/'src/technical.py').write_text('# fixture\n')
        (self.repo/'LICENSE').write_bytes((ROOT/'LICENSE').read_bytes())
        (self.repo/'secret.txt').write_text('excluded fixture')
        git('add', '.')
        git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', 'commit', '-qm', 'fixture')
        self.rev = git('rev-parse', 'HEAD')
        self.out = self.base/'candidate'

    def test_stage_and_generation_symlink(self):
        (self.repo/'src/caveman.py').write_text('raise Exception("dirty")\n')
        r = stage.stage(self.repo, self.rev, '0.1.0-comos.1', self.out)
        self.assertEqual(r['state'], 'UNSIGNED')
        self.assertFalse((self.out/'payload/secret.txt').exists())
        man = json.loads((self.out/'manifest.json').read_text())
        self.assertEqual((man['name'], man['role'], man['dependencies']), ('sis-caveman', 'shared', []))
        gen = self.base/'generation/bin'
        gen.mkdir(parents=True)
        cmd = gen/'sis-caveman'
        cmd.symlink_to(self.out/'payload/bin/sis-caveman')
        self.assertEqual(subprocess.check_output([str(cmd)], input=b'abc\n'), b'abc\n')
        self.assertIn('python', json.loads(subprocess.check_output([str(cmd), '--comos-runtime'])))
        with self.assertRaises(ValueError):
            stage.stage(self.repo, self.rev, '0.1.0-comos.1', self.out)

    def test_no_branch_or_plus_version(self):
        with self.assertRaises(ValueError):
            stage.stage(self.repo, 'HEAD', '0.1.0-comos.1', self.out)
        with self.assertRaises(ValueError):
            stage.stage(self.repo, self.rev, '0.1.0+comos.1', self.out)
        self.assertFalse(self.out.exists())


if __name__ == '__main__':
    unittest.main()
