#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Host construction/policy regressions, never a target boot or firmware test."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('policy',ROOT/'tests/comos/server-policy-check.py')
policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)


class Profile(unittest.TestCase):
    def test_physical_policy_and_no_implicit_network(self):
        self.assertTrue(policy.check(ROOT/'configs/comos_s_physical_x86_64_defconfig'))

    def test_upstream_automatic_services_are_removed_from_candidate(self):
        with tempfile.TemporaryDirectory() as tmp:
            target=Path(tmp)/'target'
            shutil.copytree(ROOT/'board/comos-s-physical/rootfs-overlay',target)
            (target/'usr/bin').mkdir(parents=True)
            for name in ('comos-core','comos-pkg','comos-cdk','python3','openssl'):
                path=target/'usr/bin'/name;path.write_text('#!/bin/sh\nexit 0\n');path.chmod(0o755)
            for name in ('S50sshd','S35nftables'):(target/'etc/init.d'/name).write_text('upstream auto-start')
            subprocess.run([str(ROOT/'board/comos-s-physical/post-build.sh'),str(target)],check=True,
                           env=dict(os.environ,BR2_EXTERNAL_ELO_OS_PATH=str(ROOT),BR2_CONFIG=str(ROOT/'configs/comos_s_physical_x86_64_defconfig')),capture_output=True)
            self.assertFalse((target/'etc/init.d/S50sshd').exists())
            self.assertFalse((target/'etc/init.d/S35nftables').exists())
            self.assertEqual((target/'usr/lib/comos/server_runtime.py').read_bytes(),(ROOT/'foundation/python/server_runtime.py').read_bytes())
            self.assertNotIn('comos-devarea-mount',(target/'etc/init.d/S35comos-data').read_text())

    def test_forbidden_graphics_and_root_ssh_profile_changes_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'config'
            base=(ROOT/'configs/comos_s_physical_x86_64_defconfig').read_text()
            for extra in ('BR2_PACKAGE_WESTON=y\n','BR2_TARGET_ENABLE_ROOT_LOGIN=y\n','BR2_SYSTEM_DHCP="eth0"\n'):
                p.write_text(base+'\n'+extra)
                with self.assertRaises(ValueError):policy.check(p)

    def test_offline_profile_and_scripts_are_byte_preserved(self):
        paths=['configs/comos_s_qemu_x86_64_defconfig','scripts/comos-s-build.sh','scripts/comos-s-qemu.sh','board/comos-s/post-build.sh']
        for path in paths:
            original=subprocess.check_output(['git','-C',str(ROOT),'show','a24c5f8:'+path])
            self.assertEqual((ROOT/path).read_bytes(),original)

    def test_recovery_entry_does_not_use_a_shell_bypass(self):
        grub=(ROOT/'board/comos-s-physical/grub.cfg').read_text()
        self.assertEqual(grub.count('menuentry '),2)
        self.assertIn('comos.mode=recovery',grub)
        self.assertNotIn('init=/bin/sh',grub)
        self.assertEqual(grub.count('rootflags=noload'),2)


if __name__=='__main__':unittest.main(verbosity=2)
