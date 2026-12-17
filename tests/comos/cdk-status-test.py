#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
ROOT = Path(__file__).resolve().parents[2]
loader = importlib.machinery.SourceFileLoader('cdk_status', str(ROOT/'foundation/tools/comos-cdk'))
spec = importlib.util.spec_from_loader(loader.name, loader)
cdk = importlib.util.module_from_spec(spec)
loader.exec_module(cdk)


class Status(unittest.TestCase):
    def test_status_never_creates_workspace_or_claims_self_hosting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)/'absent'
            result = subprocess.run(['python3', str(ROOT/'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                                    text=True, capture_output=True, check=True)
            value = json.loads(result.stdout)
            self.assertFalse(root.exists())
            self.assertFalse(value['writable'])
            self.assertFalse(value['capabilities']['self_hosting_ready'])
            self.assertFalse(value['capabilities']['development_prerequisites'])

    def test_c_alone_cannot_qualify_cpp(self):
        tools = {name: dict(status='absent', path=None, version=None) for name in cdk.probe_toolchains(Path('/nonexistent'))}
        tools['cc']['status'] = 'available'
        with patch.object(cdk, 'probe_toolchains', return_value=tools), contextlib.redirect_stdout(io.StringIO()) as output:
            cdk.cmd_status(Path('/nonexistent'))
        value = json.loads(output.getvalue())['capabilities']
        self.assertTrue(value['c_native'])
        self.assertFalse(value['cpp_native'])
        self.assertFalse(value['c_cpp_native'])

    def test_broken_tool_is_not_available(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); folder = root/'toolchains/bin'; folder.mkdir(parents=True)
            tool = folder/'g++'; tool.write_text('#!/bin/sh\necho broken\nexit 127\n'); tool.chmod(0o755)
            value = cdk.probe_toolchains(root)
            self.assertEqual(value['g++']['status'], 'unusable')


if __name__ == '__main__': unittest.main(verbosity=2)
