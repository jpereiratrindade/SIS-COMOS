#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compatibility against the actual v1 contract snapshot, without accessing W output."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import parts_build
import parts_legacy_v1


class Legacy(unittest.TestCase):
    def test_v1_implementation_is_preserved(self):
        original=subprocess.check_output(['git','-C',str(ROOT),'show','a24c5f8:foundation/python/parts_build.py'])
        self.assertEqual(hashlib.sha256(original).digest(),hashlib.sha256((ROOT/'foundation/python/parts_legacy_v1.py').read_bytes()).digest())
        self.assertIs(parts_build,parts_legacy_v1)

    def test_actual_contract_dispatches_to_legacy(self):
        fixture=ROOT/'tests/comos/fixtures/workstation-parts-v1.json'
        spec=json.loads(fixture.read_text());self.assertEqual(spec['schema'],'comos.parts.v1')
        with patch.object(sys,'argv',['comos-parts','--workspace','/unused','--spec',str(fixture),'plan']),patch.object(parts_legacy_v1,'legacy_cli') as legacy:
            parts_build.cli();legacy.assert_called_once_with()
        self.assertEqual(parts_build.commands_for('graph',['make']),[['make','sis-graph-dirclean'],['make','sis-graph']])

    def test_v2_contract_uses_independent_engine(self):
        fixture=ROOT/'contracts/server-physical-parts.json'
        with patch.object(sys,'argv',['comos-parts','--workspace',str(ROOT),'--spec',str(fixture),'plan']),patch('part_contracts.cli') as generic,patch.object(parts_legacy_v1,'legacy_cli') as legacy:
            parts_build.cli();generic.assert_called_once_with();legacy.assert_not_called()

    def test_v2_dispatch_accepts_standard_equals_option(self):
        fixture=ROOT/'contracts/server-physical-parts.json'
        with patch.object(sys,'argv',['comos-parts','--workspace',str(ROOT),'--spec='+str(fixture),'plan']),patch('part_contracts.cli') as generic:
            parts_build.cli();generic.assert_called_once_with()


if __name__=='__main__':unittest.main(verbosity=2)
