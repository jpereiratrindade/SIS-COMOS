#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Media GPT CRC and receipt-metadata regressions; no disks or VM launch."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest
import uuid
import zlib
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('offline_media',ROOT/'scripts/comos-s-offline-media.py')
media=importlib.util.module_from_spec(spec);spec.loader.exec_module(media)


class OfflineMedia(unittest.TestCase):
    def setUp(self):
        self.size=4*1024**3
        self.parts=[];offset=1024**2
        for role,length in [('esp',64*1024**2),('system',1536*1024**2),('data',1024**3)]:
            self.parts.append(dict(role=role,offset_bytes=offset,size_bytes=length,
                partuuid=str(uuid.uuid4()),fsuuid=str(uuid.uuid4())))
            offset+=length

    def test_primary_and_backup_headers_and_tables_have_valid_crc(self):
        records=dict(media.gpt(self.size,self.parts))
        self.assertEqual(records[0][510:],b'\x55\xaa')
        self.assertEqual(records[1024],records[self.size-33*512])
        for position in (512,self.size-512):
            header=bytearray(records[position][:92]); stored=struct.unpack_from('<I',header,16)[0]
            struct.pack_into('<I',header,16,0)
            self.assertEqual(stored,zlib.crc32(header))
            table_position=struct.unpack_from('<Q',header,72)[0]*512
            self.assertEqual(zlib.crc32(records[table_position]),struct.unpack_from('<I',header,88)[0])
        self.assertEqual(uuid.UUID(bytes_le=records[1024][16:32]),uuid.UUID(self.parts[0]['partuuid']))

    def test_receipt_annotations_do_not_change_disk_guid_or_gpt_bytes(self):
        enriched=copy.deepcopy(self.parts)
        for part in enriched:part.update(component='receipt-only.ext4',sha256='a'*64)
        self.assertEqual(media.gpt(self.size,self.parts),media.gpt(self.size,enriched))


if __name__=='__main__':unittest.main(verbosity=2)
