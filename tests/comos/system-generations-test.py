#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import system_generations as generations


class Generations(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.store=self.root/'store';self.store.mkdir(mode=0o700)
        self.key=self.root/'private';self.pub=self.root/'public'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(self.key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(['openssl','pkey','-in',str(self.key),'-pubout','-out',str(self.pub)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        self.s=generations.Store(self.store,self.pub,'comos-s-physical')

    def bundle(self,name='one',profile='comos-s-physical'):
        folder=self.root/name;folder.mkdir()
        (folder/'bzImage').write_bytes(b'kernel');(folder/'rootfs.ext2').write_bytes(b'base')
        obj=dict(schema='comos.system.generation.v1',generation=name,profile=profile,state_schema='comos.server.state.v1',artifacts={n:generations.sha(folder/n) for n in ('bzImage','rootfs.ext2')})
        (folder/'manifest.json').write_text(json.dumps(obj))
        subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(self.key),'-rawin','-in',str(folder/'manifest.json'),'-out',str(folder/'manifest.sig')],check=True)
        return folder

    def test_signed_staging_and_candidate_rollback(self):
        one=self.bundle();two=self.bundle('two')
        self.assertEqual(self.s.stage(one)['state'],'staged');self.s.stage(two)
        self.s.select_candidate('one');self.s.select_candidate('two')
        result=self.s.select_candidate('one',rollback=True)
        self.assertFalse(result['boot_activation']);self.assertEqual(result['scope'],'staging-only')

    def test_wrong_profile_and_signature_refused(self):
        with self.assertRaisesRegex(ValueError,'Incompatible'):self.s.stage(self.bundle(profile='other'))
        bundle=self.bundle('two');(bundle/'manifest.sig').write_bytes(b'x'*64)
        with self.assertRaises(subprocess.CalledProcessError):self.s.stage(bundle)

    def test_corruption_and_symlink_refused(self):
        bundle=self.bundle();(bundle/'bzImage').write_text('corrupt')
        with self.assertRaisesRegex(ValueError,'integrity'):self.s.stage(bundle)
        (bundle/'bzImage').unlink();(bundle/'bzImage').symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):self.s.stage(bundle)

    def test_failed_copy_does_not_advance_candidate(self):
        bundle=self.bundle()
        with patch.object(generations.shutil,'copyfileobj',side_effect=OSError('interruption')):
            with self.assertRaises(OSError):self.s.stage(bundle)
        self.assertFalse((self.store/'one').exists());self.assertFalse((self.store/'candidate.json').exists())
        self.assertEqual(list(self.store.iterdir()),[])

    def test_existing_generation_not_overwritten(self):
        bundle=self.bundle();self.s.stage(bundle)
        with self.assertRaisesRegex(ValueError,'never overwrite'):self.s.stage(bundle)

    def test_wrong_key_algorithm_and_space_exhaustion_refused(self):
        bundle=self.bundle()
        key=self.root/'rsa';public=self.root/'rsa.pub'
        subprocess.run(['openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(public)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        with self.assertRaisesRegex(ValueError,'Ed25519'):generations.inspect(bundle,public,'comos-s-physical')
        from types import SimpleNamespace
        with patch.object(generations.shutil,'disk_usage',return_value=SimpleNamespace(free=0)):
            with self.assertRaisesRegex(ValueError,'free space'):self.s.stage(bundle)
        self.assertFalse((self.store/'one').exists())

    def test_missing_store_and_unrecorded_rollback_refused(self):
        with self.assertRaises(OSError):generations.Store(self.root/'missing',self.pub,'comos-s-physical')
        self.s.stage(self.bundle())
        with self.assertRaisesRegex(ValueError,'previous'):self.s.select_candidate('one',rollback=True)
        with self.assertRaises(ValueError):self.s.select_candidate('../escape')


if __name__=='__main__':unittest.main(verbosity=2)
