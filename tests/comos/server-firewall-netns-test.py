#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Actual host nftables checks in a disposable user/network namespace ONLY.

Run with unshare -Urn. Never a target-kernel or remote SSH acceptance test.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import server_runtime


class Firewall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parent = os.environ.get('COMOS_TEST_PARENT_NETNS')
        if not parent or os.geteuid()!=0 or os.readlink('/proc/self/ns/net')==parent:
            raise RuntimeError('Refuse firewall checks outside an isolated root user/network namespace')
        cls.nft=shutil.which('nft')
        if not cls.nft:raise RuntimeError('nft missing; no acceptance inferred')

    def apply(self,config,closed=False):
        subprocess.run([self.nft,'-f','-'],input=server_runtime.firewall(config,closed),text=True,check=True,capture_output=True)
        return json.loads(subprocess.check_output([self.nft,'-j','list','table','inet','comos_server'],text=True))

    def config(self):
        c=json.loads((ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/server.json').read_text())
        c['network'].update(enabled=True,interface='eth0',mac='02:00:00:00:00:01',management_cidrs=['192.0.2.0/24'])
        c['ssh']['enabled']=True
        return server_runtime.validate(c)

    def test_real_ruleset_is_atomic_and_idempotent(self):
        for _ in range(2):result=self.apply(self.config())
        chains=[x['chain'] for x in result['nftables'] if 'chain' in x]
        self.assertEqual({c['name']:c['policy'] for c in chains},{'input':'drop','forward':'drop'})
        rules=[x['rule'] for x in result['nftables'] if 'rule' in x]
        self.assertEqual(len(rules),5)

    def test_closed_rules_remove_management_and_established_admission(self):
        self.apply(self.config())
        result=self.apply({},closed=True)
        rules=[x['rule'] for x in result['nftables'] if 'rule' in x]
        self.assertEqual(len(rules),2)
        self.assertNotIn('dport',json.dumps(rules));self.assertNotIn('established',json.dumps(rules))

    def test_repository_rule_preserves_ssh_and_closed_policy(self):
        config = self.config()
        config['repository'] = {'enabled': True, 'port': 8080}
        server_runtime.validate(config)
        result = self.apply(config)
        rules = [x['rule'] for x in result['nftables'] if 'rule' in x]
        self.assertEqual(len(rules), 6)
        self.assertIn('8080', json.dumps(rules))
        self.assertIn('22', json.dumps(rules))
        self.apply(config, closed=True)


if __name__=='__main__':unittest.main(verbosity=2)
