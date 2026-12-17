#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'foundation/python'))
from install_plan import GIB, MIB, plan


class Installation(unittest.TestCase):
    def setUp(self):
        self.inventory = {'schema': 'comos.target.inventory.v1', 'uefi': True,
                          'disks': {'exit_code': 0, 'value': {'blockdevices': [
                              dict(path='/dev/sda', type='disk', size=1000204886016, tran='sata', serial='KEEP', model='DATA'),
                              dict(path='/dev/sdb', type='disk', size=1000204886016, tran='sata', serial='INSTALL', model='OS',
                                   children=[dict(path='/dev/sdb3', fstype='btrfs', mountpoints=['/', '/home'])])]}}}

    def test_plan_preserves_other_disk_and_never_claims_installed(self):
        before = copy.deepcopy(self.inventory)
        result = plan(self.inventory, 'INSTALL')
        self.assertEqual(self.inventory, before)
        self.assertEqual(result['destination']['serial'], 'INSTALL')
        self.assertEqual(result['excluded_disks'][0]['serial'], 'KEEP')
        self.assertEqual(result['state'], 'PLANNED_ONLY')
        self.assertFalse(result['changes_applied'])
        self.assertTrue(result['requires_offline_installation'])
        self.assertEqual(result['existing_layout'][0]['mountpoints'], ['/', '/home'])
        partitions = result['partitions']
        self.assertIn('noexec', partitions[2]['options'])
        self.assertNotIn('noexec', partitions[3]['options'])
        self.assertEqual(len({p['partuuid'] for p in partitions}), 4)
        self.assertLessEqual(partitions[-1]['offset_bytes']+partitions[-1]['size_bytes'], result['destination']['size']-MIB)
        for p in partitions:
            self.assertEqual(p['offset_bytes'] % MIB, 0)
            self.assertEqual(p['size_bytes'] % MIB, 0)
            self.assertGreater(p['size_bytes'], 0)

    def test_ambiguous_or_missing_identity_refused(self):
        with self.assertRaises(ValueError): plan(self.inventory, 'UNKNOWN')
        self.inventory['disks']['value']['blockdevices'][0]['serial'] = 'INSTALL'
        with self.assertRaises(ValueError): plan(self.inventory, 'INSTALL')

    def test_no_uefi_bad_inventory_and_small_disk_refused(self):
        self.inventory['uefi'] = False
        with self.assertRaises(ValueError): plan(self.inventory, 'INSTALL')
        self.inventory['uefi'] = True
        self.inventory['disks']['exit_code'] = 1
        with self.assertRaises(ValueError): plan(self.inventory, 'INSTALL')
        self.inventory['disks']['exit_code'] = 0
        self.inventory['disks']['value']['blockdevices'][1]['size'] = 60*GIB
        with self.assertRaises(ValueError): plan(self.inventory, 'INSTALL')


if __name__ == '__main__': unittest.main(verbosity=2)
