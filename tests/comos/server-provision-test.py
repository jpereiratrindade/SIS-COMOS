#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import server_runtime
spec=importlib.util.spec_from_file_location('provision',ROOT/'scripts/comos-s-provision.py')
provision=importlib.util.module_from_spec(spec);spec.loader.exec_module(provision)


class Provision(unittest.TestCase):
    def setUp(self):
        (ROOT/'build/provisioning').mkdir(parents=True,exist_ok=True)
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/'build/provisioning');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.destination=ROOT/'build/provisioning'/(self.root.name+'-prepared')
        self.addCleanup(lambda:__import__('shutil').rmtree(self.destination,ignore_errors=True))
        self.config=json.loads((ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/server.json').read_text())
        self.policy=self.root/'policy.json'
        self.save()

    def save(self):self.policy.write_text(json.dumps(self.config))

    def test_offline_overlay_is_prepared_without_activation(self):
        provision.prepare(self.policy,self.destination)
        self.assertTrue((self.destination/'overlay/etc/comos/server.json').is_file())
        self.assertEqual((self.destination/'users.txt').stat().st_mode & 0o777,0o600)
        with self.assertRaisesRegex(ValueError,'new direct child'):provision.prepare(self.policy,self.destination)

    def test_network_authority_requires_data_and_keys(self):
        self.config['network'].update(enabled=True,interface='eth0',mac='02:00:00:00:00:01',management_cidrs=['192.0.2.0/24'])
        self.config['ssh']['enabled']=True;self.save()
        with self.assertRaisesRegex(ValueError,'requires'):provision.prepare(self.policy,self.destination)
        self.assertFalse(self.destination.exists())

    def test_explicit_data_identity_and_public_key(self):
        private=self.root/'id';subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(private)],check=True)
        part='11111111-2222-3333-4444-555555555555';fs='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        provision.prepare(self.policy,self.destination,keys=self.root/'id.pub',data_partuuid=part,data_fsuuid=fs)
        profile=(self.destination/'overlay/etc/comos/profile.conf').read_text()
        self.assertEqual(server_runtime.storage_policy(profile,''),(part,fs))
        self.assertTrue((self.destination/'overlay/etc/comos/authorized_keys/operator').is_file())

    def test_unconfigured_or_overridden_storage_refused(self):
        profile=(ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/profile.conf').read_text()
        with self.assertRaises(ValueError):server_runtime.storage_policy(profile,'comos.data_partuuid=11111111-2222-3333-4444-555555555555')
        profile=profile.replace('COMOS_DATA_PARTUUID=','COMOS_DATA_PARTUUID=11111111-2222-3333-4444-555555555555').replace('COMOS_DATA_FS_UUID=','COMOS_DATA_FS_UUID=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee')
        with self.assertRaisesRegex(ValueError,'override'):server_runtime.storage_policy(profile,'comos.data_partuuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee')
        with self.assertRaisesRegex(ValueError,'override'):server_runtime.storage_policy(profile,('comos.data_partuuid=11111111-2222-3333-4444-555555555555 '*2))

    def test_no_disk_format_or_secret_copy(self):
        with self.assertRaisesRegex(ValueError,'Both'):provision.prepare(self.policy,self.destination,data_partuuid='11111111-2222-3333-4444-555555555555')
        secret=self.root/'not-a-key';secret.write_text('-----BEGIN PRIVATE KEY-----\n')
        with self.assertRaisesRegex(ValueError,'public keys'):provision.prepare(self.policy,self.destination,keys=secret)
        self.assertFalse(self.destination.exists())


if __name__=='__main__':unittest.main(verbosity=2)
