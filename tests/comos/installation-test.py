#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import copy
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import uuid
import zlib
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import installation as install


class Installation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.bundle = self.root/'bundle'; self.bundle.mkdir()
        parts = []; start = install.CHUNK
        for name, length in [('esp', 2), ('system', 4), ('data', 4), ('development', 48)]:
            parts.append(dict(name=name, offset_bytes=start, size_bytes=length*install.CHUNK,
                              partuuid=str(uuid.uuid4()), fsuuid=str(uuid.uuid4())))
            start += length*install.CHUNK
        self.plan = {'schema': 'comos.install.plan.v1', 'changes_applied': False,
                     'destination': dict(size=64*install.CHUNK, serial='TEST-ONLY', model='REGULAR FILE'),
                     'partitions': parts}
        artifacts = {}
        for name in list(install.COMPONENTS.values())+['bzImage']:
            path = self.bundle/name; path.write_bytes((name+'\n').encode()*64)
            artifacts[name] = dict(size_bytes=path.stat().st_size, sha256=install.sha(path))
        self.manifest = {'schema': 'comos.install.bundle.v1', 'plan': self.plan, 'artifacts': artifacts}
        self.save()

    def save(self):
        path = self.bundle/'installation-manifest.json'
        path.write_text(json.dumps(self.manifest))
        self.digest = install.sha(path)

    def test_regular_file_installation_has_valid_primary_backup_gpt_and_components(self):
        destination = self.root/'new.img'
        result = install.create_file(self.bundle, destination, self.digest)
        self.assertFalse(result['physical_installation'])
        self.assertEqual(destination.stat().st_size, self.plan['destination']['size'])
        fd = os.open(destination, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        self.assertEqual(os.pread(fd, 2, 510), b'\x55\xaa')
        for offset in (install.SECTOR, destination.stat().st_size-install.SECTOR):
            header = bytearray(os.pread(fd, 92, offset))
            self.assertEqual(header[:8], b'EFI PART')
            stored_crc = struct.unpack_from('<I', header, 16)[0]
            struct.pack_into('<I', header, 16, 0)
            self.assertEqual(stored_crc, zlib.crc32(header))
            table_lba = struct.unpack_from('<Q', header, 72)[0]
            table = os.pread(fd, 16384, table_lba*install.SECTOR)
            self.assertEqual(zlib.crc32(table), struct.unpack_from('<I', header, 88)[0])
            self.assertEqual(uuid.UUID(bytes_le=table[16:32]), uuid.UUID(self.plan['partitions'][0]['partuuid']))
        for part in self.plan['partitions']:
            info = self.manifest['artifacts'][install.COMPONENTS[part['name']]]
            self.assertEqual(install.range_sha(fd, part['offset_bytes'], info['size_bytes']), info['sha256'])
        self.assertFalse(install.verify_file(self.bundle, destination, self.digest)['physical_installation'])

    def test_disk_container_corruption_is_detected_without_modifying_it(self):
        destination = self.root/'new.img'
        install.create_file(self.bundle, destination, self.digest)
        with destination.open('r+b') as stream:
            stream.seek(self.plan['partitions'][1]['offset_bytes']); stream.write(b'corrupt')
        before = destination.stat().st_mtime_ns
        with self.assertRaises(ValueError): install.verify_file(self.bundle, destination, self.digest)
        self.assertEqual(destination.stat().st_mtime_ns, before)

    def test_existing_destination_never_truncated(self):
        destination = self.root/'existing'; destination.write_text('preserve this')
        with self.assertRaises(FileExistsError): install.create_file(self.bundle, destination, self.digest)
        self.assertEqual(destination.read_text(), 'preserve this')

    def test_corrupt_input_or_unpinned_manifest_never_creates_destination(self):
        destination = self.root/'new.img'
        with self.assertRaises(ValueError): install.create_file(self.bundle, destination, '0'*64)
        self.assertFalse(destination.exists())
        (self.bundle/'rootfs.ext2').write_text('corrupt')
        with self.assertRaises(ValueError): install.create_file(self.bundle, destination, self.digest)
        self.assertFalse(destination.exists())

    def test_artifact_symlink_refused_before_destination_creation(self):
        (self.bundle/'rootfs.ext2').unlink()
        (self.bundle/'rootfs.ext2').symlink_to(self.bundle/'bzImage')
        with self.assertRaises(ValueError): install.create_file(self.bundle, self.root/'new.img', self.digest)
        self.assertFalse((self.root/'new.img').exists())

    def test_overlap_duplicate_guid_and_capacity_overflow_refused(self):
        for change in ('overlap', 'guid', 'overflow'):
            plan = copy.deepcopy(self.plan)
            if change == 'overlap': plan['partitions'][1]['offset_bytes'] = install.CHUNK
            elif change == 'guid': plan['partitions'][1]['partuuid'] = plan['partitions'][0]['partuuid']
            else: plan['partitions'][-1]['size_bytes'] = 100*install.CHUNK
            with self.subTest(change=change), self.assertRaises(ValueError): install.validate_layout(plan)

    def test_fresh_disk_identity_mounted_swap_and_stacked_children_refused(self):
        disk = dict(type='disk', serial='TEST-ONLY', size=self.plan['destination']['size'], model='REGULAR FILE', mountpoints=[None])
        for mounts in (['/'], ['/home'], ['[SWAP]']):
            child = dict(type='part', mountpoints=mounts)
            observation = dict(blockdevices=[dict(disk, children=[child])])
            with self.subTest(mounts=mounts), self.assertRaises(ValueError): install.inspect_disk(observation, self.plan['destination'])
        with self.assertRaises(ValueError): install.inspect_disk(dict(blockdevices=[disk, disk]), self.plan['destination'])
        with self.assertRaises(ValueError): install.inspect_disk(dict(blockdevices=[dict(disk, model='OTHER')]), self.plan['destination'])
        self.assertEqual(install.inspect_disk(dict(blockdevices=[disk]), self.plan['destination'])['serial'], 'TEST-ONLY')

    def test_physical_install_requires_root_before_loading_any_bundle(self):
        with patch.object(install.os, 'geteuid', return_value=1000), patch.object(install, 'load_bundle') as load:
            with self.assertRaises(ValueError): install.install_disk(self.bundle, self.digest, 'TEST-ONLY')
            load.assert_not_called()

    def test_trusted_tool_skips_busybox_symlink(self):
        real_lsblk = install.trusted_tool('lsblk')
        self.assertNotEqual(Path(real_lsblk).name, 'busybox')
        usr_bin = self.root/'usr/bin'; usr_bin.mkdir(parents=True)
        bin_dir = self.root/'bin'; bin_dir.mkdir(parents=True)
        busybox = bin_dir/'busybox'; busybox.write_text('#!/bin/sh\n'); busybox.chmod(0o755)
        (usr_bin/'lsblk').symlink_to(busybox)
        full = bin_dir/'lsblk'; full.write_text('#!/bin/sh\n'); full.chmod(0o755)
        fake_stat = type('S', (), {'st_uid': 0, 'st_mode': 0o100755})()
        real_path_cls = install.Path
        def mapped_path(value):
            mapping = {'/usr/bin': usr_bin, '/bin': bin_dir, '/usr/sbin': self.root/'usr/sbin', '/sbin': self.root/'sbin'}
            return mapping.get(value, real_path_cls(value))
        with patch.object(install, 'Path', side_effect=mapped_path), patch.object(real_path_cls, 'stat', return_value=fake_stat):
            self.assertEqual(install.trusted_tool('lsblk'), str(full.resolve()))

    def test_scsi_inquiry_truncated_model_accepted_and_wrong_model_rejected(self):
        expected = dict(size=self.plan['destination']['size'], serial='WD-WCC4J0YLSAV2', model='WDC WD10EURX-63UY4Y0')
        disk = dict(type='disk', serial='WD-WCC4J0YLSAV2', size=expected['size'], model='WDC WD10EURX-63U', mountpoints=[None])
        self.assertEqual(install.inspect_disk(dict(blockdevices=[disk]), expected)['serial'], 'WD-WCC4J0YLSAV2')
        wrong = dict(disk, model='WDC WD10EURX-63C')
        with self.assertRaises(ValueError): install.inspect_disk(dict(blockdevices=[wrong]), expected)


if __name__ == '__main__': unittest.main(verbosity=2)
