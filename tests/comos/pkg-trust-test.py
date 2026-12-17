#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Explicit pinned-key additions preserve existing package generations and trust."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import pkg_manager


class Trust(unittest.TestCase):
    def test_explicit_add_preserves_existing_and_refuses_replacement(self):
        if os.geteuid()==0:self.skipTest('Private package operations require nonroot')
        with tempfile.TemporaryDirectory() as tmp:
            base=Path(tmp)
            keys=base/'keys';pkg_manager.keygen('first',keys);pkg_manager.keygen('official',keys)
            store=base/'store';pkg_manager.init_store(store,keys/'first.pub.pem','first')
            before=(store/'trust/first.pub.pem').read_bytes()
            key=keys/'official.pub.pem'
            pin=hashlib.sha256(key.read_bytes()).hexdigest()
            obj=pkg_manager.PkgStore(store)
            obj.trust_add(key,'official',pin)
            self.assertEqual((store/'trust/first.pub.pem').read_bytes(),before)
            self.assertTrue(obj.trust_add(key,'official',pin)['already_trusted'])
            with self.assertRaises(ValueError):obj.trust_add(key,'bad','0'*64)
            other=keys/'first.pub.pem'
            with self.assertRaises(ValueError):obj.trust_add(other,'official',hashlib.sha256(other.read_bytes()).hexdigest())
            self.assertFalse((store/'current').exists())


if __name__=='__main__':unittest.main(verbosity=2)
