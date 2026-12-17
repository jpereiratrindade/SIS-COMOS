#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
from pathlib import Path
import sys
import unittest
import uuid
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import server_runtime as runtime


class Development(unittest.TestCase):
    def setUp(self):
        self.data = str(uuid.uuid4()); self.dev = str(uuid.uuid4()); self.fsuuid = str(uuid.uuid4())
        self.profile = ('COMOS_PROFILE=comos-s-physical\nCOMOS_STORAGE_MODE=partuuid-explicit\n'
                        'COMOS_DATA_VOLATILE_FALLBACK=no\nCOMOS_DATA_PARTUUID='+self.data+'\nCOMOS_DATA_FS_UUID='+str(uuid.uuid4())+'\n')
        self.dev_config = ('COMOS_DEV_MODE=partuuid-explicit\nCOMOS_DEV_DEVICE=\nCOMOS_DEV_PARTUUID='+self.dev+'\n'
                           'COMOS_DEV_FS_UUID='+self.fsuuid+'\nCOMOS_DEV_UID=1001\nCOMOS_DEV_GID=1001\n')

    def test_explicit_separate_operator_area_is_accepted(self):
        self.assertEqual(runtime.development_policy(self.profile, self.dev_config, ''), (self.dev, self.fsuuid))

    def test_data_alias_and_wrong_owner_refused(self):
        with self.assertRaises(ValueError): runtime.development_policy(self.profile, self.dev_config.replace(self.dev, self.data), '')
        with self.assertRaises(ValueError): runtime.development_policy(self.profile, self.dev_config.replace('UID=1001', 'UID=1000'), '')

    def test_kernel_cannot_override_or_duplicate_sealed_authority(self):
        for argument in ('comos.dev_partuuid='+str(uuid.uuid4()), 'comos.dev_fsuuid='+str(uuid.uuid4()),
                         'comos.dev_partuuid='+self.dev+' comos.dev_partuuid='+self.dev):
            with self.subTest(argument=argument), self.assertRaises(ValueError):
                runtime.development_policy(self.profile, self.dev_config, argument)


if __name__ == '__main__': unittest.main(verbosity=2)
