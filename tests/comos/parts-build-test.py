#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import parts_build as parts
import build_state as state


class Parts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)/'repo'; self.root.mkdir()
        subprocess.run(['git', 'init', '-q', str(self.root)], check=True)
        self.out = self.root/'output/cache'; self.out.mkdir(parents=True)
        (self.root/'.gitignore').write_text('output/\n')
        (self.out/'.config').write_text('BR2_PACKAGE_SIS_GRAPH=y\n')
        self.source = self.root/'session.sh'; self.source.write_text('#!/bin/sh\nexit 0\n')
        self.spec = {'profile': 'graph', 'protected': ['images/bzImage'], 'parts': {'session': {
            'sources': ['session.sh'], 'depends_on': ['graph'], 'authority': 'dedicated UID',
            'files': [{'source': 'session.sh', 'target': 'usr/bin/session', 'mode': '0755'}]}}}

    def test_deterministic_staging_and_ownership(self):
        with patch.object(state, 'revision', return_value={'commit': 'one', 'dirty': True}):
            first = parts.package_part(self.root, self.out, self.spec, 'session')
            second = parts.package_part(self.root, self.out, self.spec, 'session')
        self.assertEqual(first['sha256'], second['sha256'])
        with tarfile.open(first['archive']) as archive:
            info = archive.getmember('usr/bin/session')
            self.assertEqual((info.uid, info.gid, info.mode), (0, 0, 0o755))
        self.assertFalse((self.out/'target/usr/bin/session').exists())
        manifest = json.loads(Path(first['manifest']).read_text())
        self.assertIn('staged-only', manifest['activation'])
        self.assertIn('session.sh', manifest['source_inputs'])

    def test_session_change_produces_different_part(self):
        with patch.object(state, 'revision', return_value={'commit': 'one', 'dirty': True}):
            first = parts.package_part(self.root, self.out, self.spec, 'session')
            self.source.write_text('#!/bin/sh\necho updated\n')
            second = parts.package_part(self.root, self.out, self.spec, 'session')
        self.assertNotEqual(first['sha256'], second['sha256'])

    def test_traversal_and_symlink_refused(self):
        self.spec['parts']['session']['files'][0]['target'] = '../escape'
        with self.assertRaises(ValueError): parts.package_part(self.root, self.out, self.spec, 'session')
        self.spec['parts']['session']['files'][0]['target'] = 'usr/bin/session'
        self.source.unlink(); self.source.symlink_to('/etc/passwd')
        with self.assertRaises(ValueError): parts.package_part(self.root, self.out, self.spec, 'session')

    def test_operation_failure_is_not_a_successful_build(self):
        def fail(): raise ValueError('verification failed')
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            parts.execute_logged(self.root, self.out, self.spec, 'session', [], fail)
        record = json.loads(next((self.out/'comos-build-evidence').glob('*.json')).read_text())
        self.assertNotEqual(record['exit_code'], 0)
        self.assertFalse((self.out/'.comos-session-applied.json').exists())

    def test_session_detects_protected_artifact_mutation(self):
        images = self.out/'images'; images.mkdir(); kernel = images/'bzImage'; kernel.write_text('before')
        with self.assertRaisesRegex(ValueError, 'Protected cache changed'):
            parts.execute_logged(self.root, self.out, self.spec, 'session', [], lambda: kernel.write_text('after'))
        record = json.loads(next((self.out/'comos-build-evidence').glob('*.json')).read_text())
        self.assertIn('images/bzImage', record['protected_changes'])
        self.assertNotEqual(record['exit_code'], 0)

    def test_source_race_rejected(self):
        with self.assertRaisesRegex(ValueError, 'Sources changed'):
            parts.execute_logged(self.root, self.out, self.spec, 'session', [], lambda: self.source.write_text('changed'))

    def test_independent_targets(self):
        self.assertEqual(parts.commands_for('session', ['make']), [])
        self.assertEqual(parts.commands_for('graph', ['make']), [['make', 'sis-graph-dirclean'], ['make', 'sis-graph']])
        self.assertEqual(parts.commands_for('kernel', ['make']), [['make', 'linux-reconfigure']])
        self.assertEqual(parts.commands_for('assembly', ['make']), [['make']])

    def test_missing_boot_capabilities_are_explicit(self):
        self.assertTrue(parts.boot_gaps(self.out))
        config = self.out/'build/linux-test/.config'; config.parent.mkdir(parents=True)
        config.write_text('# CONFIG_BLK_DEV_INITRD is not set\n')
        self.assertIn('build/linux-test/.config:CONFIG_BLK_DEV_INITRD', parts.boot_gaps(self.out))

    def test_disabled_kconfig(self):
        path = self.out/'.config'; path.write_text('# BR2_TARGET_ENABLE_ROOT_LOGIN is not set\nBR2_x86_64=y\n')
        self.assertEqual(parts.effective(path)['BR2_TARGET_ENABLE_ROOT_LOGIN'], 'n')


if __name__ == '__main__': unittest.main(verbosity=2)
