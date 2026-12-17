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
import sys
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

    @staticmethod
    def _write_fake_tool(directory: Path, name: str, output: str = 'tool 1.0', rc: int = 0) -> Path:
        tool = directory / name
        tool.write_text(f'#!/bin/sh\necho "{output}"\nexit {rc}\n')
        tool.chmod(0o755)
        return tool

    def _setup_self_hosting_sandbox(self, tmp_path: Path, omit=(), broken=()):
        root = tmp_path / 'dev_root'
        tc_bin = root / 'toolchains/bin'
        tc_bin.mkdir(parents=True)
        (root / 'projects').mkdir(mode=0o700)
        (root / 'packages').mkdir(mode=0o700)
        tools = ('cc', 'gcc', 'c++', 'g++', 'python3', 'make', 'cmake', 'comos-pkg', 'openssl')
        for name in tools:
            if name in omit:
                continue
            if name in broken:
                self._write_fake_tool(tc_bin, name, 'broken', rc=127)
            else:
                self._write_fake_tool(tc_bin, name, f'{name} 1.0.0', rc=0)
        return root, tc_bin

    def test_self_hosting_ready_with_0555_dev_root_and_0700_subdirs(self):
        if os.geteuid() == 0:
            self.skipTest('DAC 0555 permission test requires non-root UID')
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            root.chmod(0o555)
            try:
                env = dict(os.environ, PATH=str(tc_bin))
                env.pop('COMOS_PKG_ROOT', None)
                result = subprocess.run(
                    [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                    text=True, capture_output=True, check=True, env=env,
                )
            finally:
                root.chmod(0o755)
            payload = json.loads(result.stdout)
            self.assertTrue(payload['writable'])
            self.assertTrue(payload['executable'])
            self.assertTrue(payload['package_store']['ready'])
            self.assertFalse(payload['package_store']['initialized'])
            self.assertEqual(payload['package_store']['trusted_keys'], 0)
            self.assertTrue(payload['capabilities']['self_hosting_ready'])
            # Read-only guarantee: user-store was NOT created.
            self.assertFalse((root / 'packages/user-store').exists())

    def test_self_hosting_ready_with_initialized_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            store = root / 'packages/user-store'
            for sub in ('store', 'generations', 'trust'):
                (store / sub).mkdir(parents=True)
            (store / 'trust/selfhost.pub.pem').write_text('-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n')
            (store / 'abi').write_text('comos-abi-1\n')
            env = dict(os.environ, PATH=str(tc_bin))
            env.pop('COMOS_PKG_ROOT', None)
            result = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                text=True, capture_output=True, check=True, env=env,
            )
            payload = json.loads(result.stdout)
            self.assertTrue(payload['package_store']['ready'])
            self.assertTrue(payload['package_store']['initialized'])
            self.assertEqual(payload['package_store']['trusted_keys'], 1)
            self.assertTrue(payload['capabilities']['self_hosting_ready'])

    def test_0555_dev_root_without_writable_projects_is_not_writable(self):
        if os.geteuid() == 0:
            self.skipTest('DAC 0555 permission test requires non-root UID')
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            projects = root / 'projects'
            projects.chmod(0o555)
            root.chmod(0o555)
            try:
                env = dict(os.environ, PATH=str(tc_bin))
                env.pop('COMOS_PKG_ROOT', None)
                result = subprocess.run(
                    [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                    text=True, capture_output=True, check=True, env=env,
                )
            finally:
                root.chmod(0o755)
                projects.chmod(0o700)
            payload = json.loads(result.stdout)
            self.assertFalse(payload['writable'])
            self.assertFalse(payload['capabilities']['self_hosting_ready'])

    def test_noexec_volume_rejects_self_hosting(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            st_noexec = getattr(os, 'ST_NOEXEC', 8)
            fake_stat = os.statvfs_result((4096, 4096, 1000, 1000, 1000, 1000, 1000, 1000, st_noexec, 255))
            with patch.dict(os.environ, {'PATH': str(tc_bin)}, clear=False), \
                    patch('os.statvfs', return_value=fake_stat), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                os.environ.pop('COMOS_PKG_ROOT', None)
                cdk.cmd_status(root)
            payload = json.loads(output.getvalue())
            self.assertFalse(payload['executable'])
            self.assertFalse(payload['package_store']['executable'])
            self.assertFalse(payload['package_store']['ready'])
            self.assertFalse(payload['capabilities']['self_hosting_ready'])

    def test_missing_or_unusable_build_and_pkg_tools_reject_self_hosting(self):
        for tool in ('make', 'cmake', 'comos-pkg', 'openssl'):
            for mode in ('omit', 'broken'):
                with self.subTest(tool=tool, mode=mode):
                    with tempfile.TemporaryDirectory() as tmp:
                        kwargs = {'omit': (tool,)} if mode == 'omit' else {'broken': (tool,)}
                        root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp), **kwargs)
                        env = dict(os.environ, PATH=str(tc_bin))
                        env.pop('COMOS_PKG_ROOT', None)
                        result = subprocess.run(
                            [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                            text=True, capture_output=True, check=True, env=env,
                        )
                        payload = json.loads(result.stdout)
                        self.assertFalse(payload['capabilities']['self_hosting_ready'])
                        if tool in ('comos-pkg', 'openssl'):
                            self.assertFalse(payload['package_store']['ready'])

    def test_corrupted_or_symlinked_store_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            env = dict(os.environ, PATH=str(tc_bin))
            env.pop('COMOS_PKG_ROOT', None)
            store = root / 'packages/user-store'
            target = Path(tmp) / 'external'
            target.mkdir()
            store.symlink_to(target)
            res = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                text=True, capture_output=True, check=True, env=env,
            )
            self.assertFalse(json.loads(res.stdout)['package_store']['ready'])
            self.assertFalse(json.loads(res.stdout)['capabilities']['self_hosting_ready'])

            store.unlink()
            (store / 'store').mkdir(parents=True)
            # Missing generations/ and trust/
            res = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                text=True, capture_output=True, check=True, env=env,
            )
            self.assertFalse(json.loads(res.stdout)['package_store']['ready'])
            self.assertFalse(json.loads(res.stdout)['capabilities']['self_hosting_ready'])

            # Symlinked store/ subdirectory
            (store / 'generations').mkdir()
            (store / 'trust').mkdir()
            (store / 'store').rmdir()
            (store / 'store').symlink_to(target)
            res = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                text=True, capture_output=True, check=True, env=env,
            )
            self.assertFalse(json.loads(res.stdout)['package_store']['ready'])
            self.assertFalse(json.loads(res.stdout)['capabilities']['self_hosting_ready'])

    def test_comos_pkg_root_override_and_no_parent_walk(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, tc_bin = self._setup_self_hosting_sandbox(Path(tmp))
            missing_parent_store = Path(tmp) / 'no_such_parent/user-store'
            env = dict(os.environ, PATH=str(tc_bin), COMOS_PKG_ROOT=str(missing_parent_store))
            res = subprocess.run(
                [sys.executable, '-B', str(ROOT / 'foundation/tools/comos-cdk'), '--dev-root', str(root), 'status'],
                text=True, capture_output=True, check=True, env=env,
            )
            payload = json.loads(res.stdout)
            self.assertFalse(payload['package_store']['ready'])
            self.assertFalse(payload['capabilities']['self_hosting_ready'])
            self.assertFalse(missing_parent_store.parent.exists())

    def test_probe_toolchains_passes_augmented_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tc_bin = root / 'toolchains/bin'
            tc_bin.mkdir(parents=True)
            self._write_fake_tool(tc_bin, 'sibling-helper', 'helper 9.9', rc=0)
            wrapper = tc_bin / 'g++'
            wrapper.write_text('#!/bin/sh\nexec sibling-helper\n')
            wrapper.chmod(0o755)
            value = cdk.probe_toolchains(root)
            self.assertEqual(value['g++']['status'], 'available')
            self.assertEqual(value['g++']['version'], 'helper 9.9')


if __name__ == '__main__': unittest.main(verbosity=2)
