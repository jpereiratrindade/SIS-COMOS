#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import copy
import json
from pathlib import Path
import subprocess
import shutil
import tempfile
import sys
import unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'foundation/python'))
import server_runtime as runtime


class Server(unittest.TestCase):
    def setUp(self):
        self.config=json.loads((ROOT/'board/comos-s-physical/rootfs-overlay/etc/comos/server.json').read_text())
        self.resolver_writer = runtime.resolver_write
        self.resolver = patch.object(runtime, 'resolver_write').start()
        self.addCleanup(patch.stopall)

    def authorized(self):
        self.config['network'].update(enabled=True,interface='eth0',mac='02:00:00:00:00:01',management_cidrs=['192.0.2.0/24'])
        self.config['ssh']['enabled']=True
        return runtime.validate(self.config)

    def test_default_is_explicitly_offline(self):
        runtime.validate(self.config)
        with patch.object(runtime,'state_write'),patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'command') as command:
            runtime.start(self.config)
        self.assertEqual(len(command.call_args_list),1)
        self.assertNotIn('tcp dport',command.call_args.kwargs['input'])

    def test_unknown_fields_and_implicit_authority_refused(self):
        self.config['network']['address']='automatic'
        with self.assertRaises(ValueError):runtime.validate(self.config)
        del self.config['network']['address'];self.config['ssh']['enabled']=True
        with self.assertRaisesRegex(ValueError,'requires'):runtime.validate(self.config)

    def test_injection_and_open_management_refused(self):
        self.authorized();self.config['network']['interface']='eth0;reboot'
        with self.assertRaises(ValueError):runtime.validate(self.config)
        self.config['network']['interface']='eth0';self.config['network']['management_cidrs']=['0.0.0.0/0']
        # A universal network is not a bounded management authorization.
        with self.assertRaises(ValueError):runtime.validate(self.config)

    def test_firewall_scoped_and_key_only(self):
        config=self.authorized();rules=runtime.firewall(config)
        self.assertIn('policy drop',rules);self.assertIn('192.0.2.0/24',rules)
        self.assertNotIn('flush ruleset',rules)
        self.assertNotIn('tcp dport',runtime.firewall(config,closed=True))
        self.assertNotIn('established',runtime.firewall(config,closed=True))
        ssh=runtime.ssh_config(config)
        self.assertIn('Subsystem sftp internal-sftp', ssh)
        for line in ('PermitRootLogin no','PasswordAuthentication no','AuthenticationMethods publickey','AllowUsers operator','AllowTcpForwarding no'):
            self.assertIn(line,ssh)

    def test_missing_storage_closes_before_opening_network(self):
        config=self.authorized()
        with patch.object(runtime,'state_write'),patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'network_device',return_value='eth0'),patch.object(runtime,'storage_ready',return_value=False),patch.object(runtime,'command') as command:
            with self.assertRaisesRegex(ValueError,'storage'):runtime.start(config)
        self.assertEqual(len(command.call_args_list),1)
        self.assertNotIn('tcp dport',command.call_args.kwargs['input'])

    def test_repository_needs_explicit_bounded_authorization(self):
        self.config['repository'] = {'enabled': True, 'port': 8080}
        with self.assertRaisesRegex(ValueError, 'Repository requires'):
            runtime.validate(self.config)
        config = self.authorized()
        rules = runtime.firewall(config)
        self.assertIn('ip saddr { 192.0.2.0/24 } tcp dport 8080 accept', rules)
        self.assertIn('tcp dport 22 accept', rules)
        self.assertNotIn('8080', runtime.firewall(config, closed=True))
        self.config['repository']['enabled'] = False
        self.assertNotIn('8080', runtime.firewall(runtime.validate(self.config)))
        for value in (True, 22, 0, 65536, '8080'):
            self.config['repository']['port'] = value
            with self.subTest(port=value), self.assertRaises(ValueError):
                runtime.validate(self.config)

    def test_explicit_ssh_roles_are_bounded_and_root_is_refused(self):
        config = self.authorized()
        for users in (['admin', 'dev', 'normal'], ['operator', 'admin']):
            config['ssh']['users'] = users
            self.assertIn('AllowUsers '+' '.join(users)+'\n', runtime.ssh_config(runtime.validate(config)))
        for users in ([], ['root'], ['admin', 'admin'], ['admin;reboot'], 'admin', [1]):
            config['ssh']['users'] = users
            with self.subTest(users=users), self.assertRaises(ValueError): runtime.validate(config)

    def test_recovery_keeps_network_off(self):
        config=self.authorized()
        with patch.object(runtime,'state_write') as status,patch.object(runtime,'recovery',return_value=True),patch.object(runtime,'command') as command:
            runtime.start(config)
        self.assertEqual(status.call_args.args[0]['state'],'RECOVERY')
        self.assertEqual(len(command.call_args_list),1)

    def test_firewall_failure_prevents_network(self):
        with patch.object(runtime,'state_write'),patch.object(runtime,'command',side_effect=subprocess.CalledProcessError(1,['nft'])) as command:
            with self.assertRaises(subprocess.CalledProcessError):runtime.start(self.authorized())
        self.assertEqual(len(command.call_args_list),1)

    def test_reconnect_lease_and_loss(self):
        config=self.authorized();env=dict(interface='eth0',ip='192.0.2.10',subnet='255.255.255.0',router='192.0.2.1',dns='192.0.2.53 192.0.2.54')
        with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'network_device',return_value='eth0'),patch.object(runtime,'state_write') as status,patch.object(runtime,'command') as command:
            for event in ('bound','renew','deconfig'):runtime.lease(config,event,env)
        self.assertEqual(status.call_args.args[0]['state'],'NETWORK_LOST')
        self.assertEqual(len(command.call_args_list),7)
        self.assertEqual(self.resolver.call_args_list[0].args[0], ['192.0.2.53', '192.0.2.54'])
        self.assertEqual(self.resolver.call_args.args[0], [])
        self.assertEqual(status.call_args.args[1], 'network.json')

    def test_invalid_dns_never_changes_network_or_resolver(self):
        for dns in ('192.0.2.53\noptions', '127.0.0.1', '224.0.0.1', '0.0.0.0', '255.255.255.255', '1.1.1.1 2.2.2.2 3.3.3.3 4.4.4.4'):
            with self.subTest(dns=dns), patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'network_device',return_value='eth0'),patch.object(runtime,'command') as command:
                with self.assertRaises(ValueError):runtime.lease(self.authorized(),'bound',dict(interface='eth0',ip='192.0.2.10',subnet='24',dns=dns))
                command.assert_not_called()
                self.resolver.assert_not_called()

    def test_resolver_atomic_on_volatile_filesystem(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(runtime,'RESOLVER',Path(tmp)/'resolv.conf'), patch.object(runtime,'secure') as secure:
            # Test the real writer; the surrounding suite patches privileged I/O.
            writer = self.resolver_writer
            writer(['192.0.2.53'])
            path=Path(tmp)/'resolv.conf'
            self.assertIn('nameserver 192.0.2.53\n',path.read_text())
            self.assertEqual(path.stat().st_mode & 0o777,0o644)
            writer([])
            self.assertNotIn('nameserver',path.read_text())
            secure.assert_called()

    def test_bad_lease_has_no_mutations(self):
        with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'network_device',return_value='eth0'),patch.object(runtime,'command') as command:
            with self.assertRaises(ValueError):runtime.lease(self.authorized(),'bound',dict(interface='eth0',ip='192.0.2.2;id',subnet='24'))
        command.assert_not_called()

    def test_arbitrary_service_and_root_command_refused(self):
        self.config['services']=[dict(name='bad',argv=['/bin/sh','-c','reboot'],timeout_seconds=5,memory_mib=64)]
        with self.assertRaisesRegex(ValueError,'qualified'):runtime.validate(self.config)
        with self.assertRaisesRegex(ValueError,'not authorized'):runtime.run_service({'services':[]},'bad')

    def test_host_sshd_effective_configuration_remains_key_only(self):
        # Parse only; no daemon, listener or remote authentication is started.
        with tempfile.TemporaryDirectory() as tmp:
            key=Path(tmp)/'host';config=Path(tmp)/'sshd.conf'
            subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(key)],check=True)
            text=runtime.ssh_config(self.authorized()).replace('/data/identity/ssh/ssh_host_ed25519_key',str(key))
            config.write_text(text)
            output=subprocess.check_output([shutil.which('sshd'),'-T','-f',str(config)],text=True)
            for setting in ('permitrootlogin no','passwordauthentication no','authenticationmethods publickey','allowusers operator','allowtcpforwarding no'):
                self.assertIn(setting,output.splitlines())

    def test_missing_storage_never_creates_directories(self):
        with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'storage_ready',return_value=False),patch.object(runtime,'secure') as secure:
            with self.assertRaisesRegex(ValueError,'persistent'):runtime.prepare_data()
        secure.assert_not_called()

    def test_authorized_layout_creates_only_scoped_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            data=Path(tmp);(data/'identity').mkdir()
            with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'storage_ready',return_value=True),patch.object(runtime,'secure'),patch.object(runtime.os,'chown') as chown:
                runtime.prepare_data(data)
            self.assertEqual(len(chown.call_args_list),5)
            self.assertEqual((data/'operator').stat().st_mode & 0o777,0o700)
            self.assertTrue((data/'state/system-generations').is_dir())

    def test_invalid_existing_layout_is_never_repaired(self):
        with tempfile.TemporaryDirectory() as tmp:
            data=Path(tmp);(data/'operator').mkdir(mode=0o777)
            with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'storage_ready',return_value=True),patch.object(runtime,'secure'),patch.object(runtime.os,'chown') as chown:
                with self.assertRaisesRegex(ValueError,'incompatible authority'):runtime.prepare_data(data)
            self.assertFalse((data/'jobs').exists());chown.assert_not_called()

    def test_service_failure_is_visible(self):
        service=dict(name='inventory',argv=['/usr/bin/comos-core','inventory'],timeout_seconds=5,memory_mib=64)
        self.config['services']=[service];runtime.validate(self.config)
        with patch.object(runtime,'recovery',return_value=False),patch.object(runtime,'storage_ready',return_value=True),patch.object(runtime,'secure'),patch.object(runtime.subprocess,'run',side_effect=subprocess.CalledProcessError(2,service['argv'])):
            with self.assertRaises(subprocess.CalledProcessError):runtime.run_service(self.config,'inventory')

    def test_stale_daemon_pid_is_not_reported_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); pidfile=root/'sshd.pid'; proc=root/'proc'; proc.mkdir()
            self.assertEqual(runtime.observe_daemon(pidfile,'/usr/sbin/sshd',proc)['state'],'not-recorded')
            pidfile.write_text('1234\n')
            self.assertEqual(runtime.observe_daemon(pidfile,'/usr/sbin/sshd',proc)['state'],'not-running')
            pidfile.write_text('../../bad\n')
            self.assertEqual(runtime.observe_daemon(pidfile,'/usr/sbin/sshd',proc)['state'],'invalid-pid-file')

    def test_root_read_only_status_failure_never_changes_firewall_or_state(self):
        with patch.object(runtime,'load',side_effect=ValueError('invalid policy')),patch.object(runtime.os,'geteuid',return_value=0),patch.object(runtime.sys,'argv',['comos-server','status']),patch.object(runtime,'command') as command,patch.object(runtime,'state_write') as state:
            with self.assertRaises(SystemExit):runtime.cli()
            command.assert_not_called();state.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
