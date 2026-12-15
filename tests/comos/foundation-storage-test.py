#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Unit tests for board/comos-common/rootfs/usr/lib/comos/storage.sh."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STORAGE_SH = ROOT / 'board/comos-common/rootfs/usr/lib/comos/storage.sh'


class StorageHelperTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.sys_block = self.root / 'sys_block'
        self.sys_block.mkdir()
        self.cmdline = self.root / 'cmdline'
        self.mountinfo = self.root / 'mountinfo'

    def run_sh(self, body: str, extra_env=None):
        env = os.environ.copy()
        env.update({
            'COMOS_SYS_BLOCK': str(self.sys_block),
            'COMOS_DEV_PREFIX': '/dev',
            'COMOS_PROC_CMDLINE': str(self.cmdline),
            'COMOS_PROC_MOUNTINFO': str(self.mountinfo),
        })
        if extra_env:
            env.update(extra_env)
        script = f'. "{STORAGE_SH}"\n{body}\n'
        return subprocess.run(['/bin/sh', '-c', script], env=env, capture_output=True, text=True)

    def add_block(self, name: str, devtype: str, partuuid: str | None, majmin: str):
        d = self.sys_block / name
        d.mkdir()
        (d / 'dev').write_text(f'{majmin}\n')
        lines = [f'DEVTYPE={devtype}', f'DEVNAME={name}']
        if partuuid is not None:
            lines.append(f'PARTUUID={partuuid}')
        (d / 'uevent').write_text('\n'.join(lines) + '\n')

    def test_uuid_and_node_id_validation(self):
        r = self.run_sh('comos_is_uuid 11111111-2222-3333-4444-555555555555')
        self.assertEqual(r.returncode, 0)
        r = self.run_sh('comos_is_uuid 11111111-2222-3333-4444-55555555555g')
        self.assertNotEqual(r.returncode, 0)
        r = self.run_sh('comos_is_node_id 0123456789abcdef0123456789abcdef')
        self.assertEqual(r.returncode, 0)
        r = self.run_sh('comos_is_node_id 0123456789ABCDEF0123456789abcdef')
        self.assertNotEqual(r.returncode, 0)

    def test_cmdline_parsing_and_rejection(self):
        u = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
        self.cmdline.write_text(f'root=PARTUUID=1234 ro comos.data_partuuid={u} quiet\n')
        r = self.run_sh('comos_cmdline_get comos.data_partuuid')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), u)

        r = self.run_sh('comos_cmdline_get comos.missing')
        self.assertEqual(r.returncode, 1)

        self.cmdline.write_text('comos.data_partuuid=bad;id\n')
        r = self.run_sh('comos_cmdline_get comos.data_partuuid')
        self.assertEqual(r.returncode, 2)

    def test_find_partuuid_unique_missing_and_ambiguous(self):
        u1 = '11111111-2222-3333-4444-555555555555'
        u2 = '99999999-2222-3333-4444-555555555555'
        # Whole disk with matching PARTUUID must be ignored; only partition matches.
        self.add_block('sdb', 'disk', u1, '8:16')
        self.add_block('sdb3', 'partition', u1.upper(), '8:19')
        r = self.run_sh(f'comos_find_partuuid {u1}')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), '/dev/sdb3')

        r = self.run_sh(f'comos_find_partuuid {u2}')
        self.assertEqual(r.returncode, 1)

        # Duplicate PARTUUID across USB and internal disk must fail closed (rc=2).
        self.add_block('sda3', 'partition', u1, '8:3')
        r = self.run_sh(f'comos_find_partuuid {u1}')
        self.assertEqual(r.returncode, 2)

    def test_root_dev_majmin_collision(self):
        self.add_block('vda', 'disk', None, '254:0')
        self.add_block('vdb', 'disk', None, '254:16')
        self.mountinfo.write_text(
            '1 1 0:2 / / rw,relatime - rootfs rootfs rw\n'
            '21 1 254:0 / / ro,relatime - ext4 /dev/root ro\n'
        )
        r = self.run_sh('comos_root_dev_majmin')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), '254:0')
        r = self.run_sh('comos_dev_majmin /dev/vdb')
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), '254:16')


if __name__ == '__main__':
    unittest.main()

