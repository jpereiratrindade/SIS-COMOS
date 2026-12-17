#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Offline migration primitives on disposable files, never physical devices.

Synthetic geometry validates write confinement/integrity/rollback. It does not
qualify a real GPT layout, a migration bundle producer or physical deployment.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import ab_migration


class Migration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.bundle = self.base/'bundle'; self.bundle.mkdir()
        self.disk = self.base/'disk.img'
        self.disk.write_bytes(b'\0'*(2*1024*1024))
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(self.base/'private.pem')],check=True,capture_output=True)
        subprocess.run(['openssl','pkey','-in',str(self.base/'private.pem'),'-pubout','-out',str(self.bundle/'migration.pub.pem')],check=True,capture_output=True)
        artifacts = {}
        for name, content in {
            'esp-before.vfat': b'e'*65536, 'esp-after.vfat': b'E'*65536,
            'root-b.ext2': b'B'*65536,
            'gpt-primary-before.bin': b'p'*(34*512), 'gpt-primary-after.bin': b'P'*(34*512),
            'gpt-backup-before.bin': b'q'*(33*512), 'gpt-backup-after.bin': b'Q'*(33*512),
        }.items():
            (self.bundle/name).write_bytes(content)
            artifacts[name] = {'bytes':len(content),'sha256':hashlib.sha256(content).hexdigest()}
        self.value = dict(schema='comos.ab.migration.v1', serial='WD-WCC4J0YLSAV2', model='test-only',
            bytes=self.disk.stat().st_size, esp_offset=65536, data_offset=1024*1024,
            root=dict(a_offset=262144,b_offset=524288,slot_bytes=262144,a_fs_bytes=65536,
                      a_sha256=hashlib.sha256(b'A'*65536).hexdigest()), artifacts=artifacts)
        with self.disk.open('r+b') as out:
            for name, offset in [('gpt-primary-before.bin',0),('gpt-backup-before.bin',self.value['bytes']-33*512),
                                 ('esp-before.vfat',65536)]:
                out.seek(offset); out.write((self.bundle/name).read_bytes())
            out.seek(262144); out.write(b'A'*65536)
            out.seek(1024*1024); out.write(b'DATA_DEV_WITNESS')
        self.sign()

    def sign(self):
        path=self.bundle/'migration.json'; path.write_text(json.dumps(self.value))
        subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(self.base/'private.pem'),'-rawin',
                        '-in',str(path),'-out',str(self.bundle/'migration.sig')],check=True,capture_output=True)
        self.pin=ab_migration.hash_file(path)

    def run_migration(self, **kwargs):
        return ab_migration.migrate(self.bundle,self.pin,self.disk,image=True,**kwargs)

    def test_preflight_has_no_writes(self):
        before=self.disk.read_bytes()
        self.assertEqual(self.run_migration()['state'],'PREFLIGHT_PASS')
        self.assertEqual(self.disk.read_bytes(),before)

    def test_apply_is_confined_and_rollback_preserves_original_and_data(self):
        before=self.disk.read_bytes()
        result=self.run_migration(apply=True,authorize_serial=self.value['serial'])
        self.assertEqual(result['state'],'APPLIED')
        after=self.disk.read_bytes()
        for begin,end in [(34*512,65536),(131072,524288),(589824,self.value['bytes']-33*512)]:
            self.assertEqual(before[begin:end],after[begin:end])
        self.assertNotEqual(before,after)
        # Emulate the expected bootloader update of the ESP environment.
        with self.disk.open('r+b') as stream: stream.seek(65536+100); stream.write(b'boot-confirmed')
        self.run_migration(apply=True,authorize_serial=self.value['serial'],rollback=True)
        restored=self.disk.read_bytes()
        self.assertEqual(restored[:524288],before[:524288])
        self.assertEqual(restored[589824:],before[589824:])

    def test_wrong_authority_and_physical_mode_refused(self):
        before=self.disk.read_bytes()
        with self.assertRaises(ValueError): self.run_migration(apply=True,authorize_serial='other-disk')
        with self.assertRaises(ValueError):
            ab_migration.migrate(self.bundle,self.pin,self.disk,image=False)
        self.assertEqual(before,self.disk.read_bytes())

    def test_tampered_manifest_artifact_and_source_refused(self):
        before=self.disk.read_bytes()
        with self.assertRaises(ValueError): ab_migration.migrate(self.bundle,'0'*64,self.disk,image=True)
        package=self.bundle/'root-b.ext2'; original=package.read_bytes(); package.write_bytes(b'X'*len(original))
        with self.assertRaises(ValueError): self.run_migration()
        package.write_bytes(original)
        with self.disk.open('r+b') as stream: stream.seek(262144); stream.write(b'changed')
        with self.assertRaises(ValueError): self.run_migration(apply=True,authorize_serial=self.value['serial'])
        self.assertEqual(self.disk.read_bytes()[524288:],before[524288:])

    def test_overlapping_layout_and_symlink_destination_refused(self):
        self.value['root']['b_offset']=self.value['root']['a_offset']; self.sign()
        with self.assertRaises(ValueError): self.run_migration()
        self.value['root']['b_offset']=524288; self.sign()
        link=self.base/'link.img'; link.symlink_to(self.disk)
        with self.assertRaises(ValueError): ab_migration.migrate(self.bundle,self.pin,link,image=True)


if __name__=='__main__': unittest.main(verbosity=2)
