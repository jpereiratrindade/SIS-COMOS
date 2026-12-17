# SPDX-License-Identifier: GPL-3.0-only
"""COMOS-S explicit operational policy; no probing that grants disk/network authority."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile
import uuid

CONFIG = Path('/etc/comos/server.json')
RUN = Path('/run/comos/server')
RESOLVER = Path('/run/resolv.conf')


def exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError('Unknown or missing policy fields')


def validate(config):
    if not isinstance(config, dict): raise ValueError('Policy must be an object')
    exact(config, ['schema', 'network', 'ssh', 'services'] + (['repository'] if 'repository' in config else []))
    if config['schema'] != 'comos.server.v1': raise ValueError('Unsupported server policy')
    network, ssh = config['network'], config['ssh']
    exact(network, ['enabled', 'interface', 'mac', 'mode', 'management_cidrs'])
    exact(ssh, ['enabled', 'port'] + (['users'] if 'users' in ssh else []))
    if 'users' in ssh:
        users = ssh['users']
        if (not isinstance(users, list) or not users or any(not isinstance(u, str) for u in users)
                or len(set(users)) != len(users) or set(users) - {'operator', 'admin', 'dev', 'normal'}):
            raise ValueError('Invalid explicit SSH users')
    if type(network['enabled']) is not bool or type(ssh['enabled']) is not bool:
        raise ValueError('Authorization must be boolean')
    if network['mode'] != 'dhcp': raise ValueError('Only explicit DHCP policy supported in this increment')
    if not isinstance(network['management_cidrs'], list): raise ValueError('CIDRs must be a list')
    for cidr in network['management_cidrs']:
        subnet = ipaddress.IPv4Network(cidr, strict=True)
        if subnet.prefixlen == 0 or subnet.is_multicast or subnet.is_loopback:
            raise ValueError('Unbounded or invalid management network')
    if network['enabled']:
        if not re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,14}', network['interface']):
            raise ValueError('Invalid interface')
        if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', network['mac']):
            raise ValueError('Explicit lowercase hardware MAC required')
    elif network['interface'] or network['mac'] or network['management_cidrs']:
        raise ValueError('Disabled network must not carry dormant authorizations')
    if type(ssh['port']) is not int or not 1 <= ssh['port'] <= 65535: raise ValueError('Invalid SSH port')
    if ssh['enabled'] and (not network['enabled'] or not network['management_cidrs']):
        raise ValueError('SSH requires explicitly authorized management CIDRs')
    if 'repository' in config:
        repo = config['repository']
        exact(repo, ['enabled', 'port'])
        if type(repo['enabled']) is not bool or type(repo['port']) is not int or not 1024 <= repo['port'] <= 65535:
            raise ValueError('Invalid repository authorization/port')
        if repo['port'] == ssh['port']:
            raise ValueError('Repository and SSH ports must be distinct')
        if repo['enabled'] and (not network['enabled'] or not network['management_cidrs']):
            raise ValueError('Repository requires explicitly authorized management CIDRs')
    if not isinstance(config['services'], list): raise ValueError('Services must be a list')
    names = set()
    for service in config['services']:
        exact(service, ['name', 'argv', 'timeout_seconds', 'memory_mib'])
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,31}', service['name']) or service['name'] in names:
            raise ValueError('Invalid or duplicate native service name')
        names.add(service['name'])
        # Initial qualified native service. New services require a reviewed policy increment.
        if service['argv'] != ['/usr/bin/comos-core', 'inventory']:
            raise ValueError('Native service command has not been qualified')
        if type(service['timeout_seconds']) is not int or not 1 <= service['timeout_seconds'] <= 60:
            raise ValueError('Service timeout outside qualified range')
        if type(service['memory_mib']) is not int or not 16 <= service['memory_mib'] <= 256:
            raise ValueError('Service memory outside qualified range')
    return config


def secure(path, mode=None, directory=False):
    path = Path(path)
    current = path
    while current != current.parent:
        info = current.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('Unsafe policy/state path: '+str(current))
        current = current.parent
    info = path.stat()
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or (mode is not None and stat.S_IMODE(info.st_mode) != mode):
        raise ValueError('Invalid regular file or mode: '+str(path))
    return path


def load():
    secure(CONFIG)
    return validate(json.loads(CONFIG.read_text()))


def command(argv, **kwargs):
    return subprocess.run(argv, check=True, timeout=20, **kwargs)


def firewall(config, closed=False):
    # Atomic replacement of this table only; never flush another owner's rules.
    networks = [] if closed else config['network']['management_cidrs']
    ssh = {'enabled': False} if closed else config['ssh']
    allow = ''
    if not closed and ssh['enabled']:
        allow = 'iifname "'+config['network']['interface']+'" ip saddr { '+', '.join(networks)+' } tcp dport '+str(ssh['port'])+' accept\n'
    repo = config.get('repository', {'enabled': False})
    if not closed and repo['enabled']:
        allow += 'iifname "'+config['network']['interface']+'" ip saddr { '+', '.join(networks)+' } tcp dport '+str(repo['port'])+' accept\n'
    dhcp = '' if closed or not config['network']['enabled'] else 'iifname "'+config['network']['interface']+'" udp sport 67 udp dport 68 accept\n'
    return ('destroy table inet comos_server\n'
            'table inet comos_server {\n chain input { type filter hook input priority -10; policy drop;\n'
            'iifname "lo" accept\nct state invalid drop\n'+('' if closed else 'ct state established,related accept\n')+dhcp+allow+
            '}\n chain forward { type filter hook forward priority -10; policy drop; }\n}\n')


def ssh_config(config):
    return ('Port '+str(config['ssh']['port'])+'\nAddressFamily inet\n'
            'HostKey /data/identity/ssh/ssh_host_ed25519_key\n'
            'PidFile /run/comos/server/sshd.pid\n'
            'AuthorizedKeysFile /etc/comos/authorized_keys/%u\n'
            'AllowUsers '+' '.join(config['ssh'].get('users', ['operator']))+'\nPermitRootLogin no\nPasswordAuthentication no\n'
            'KbdInteractiveAuthentication no\nAuthenticationMethods publickey\nPubkeyAuthentication yes\n'
            'PermitEmptyPasswords no\nUsePAM no\nStrictModes yes\n'
            'AllowAgentForwarding no\nAllowTcpForwarding no\nX11Forwarding no\nPermitTunnel no\n'
            'Subsystem sftp internal-sftp\n'
            'MaxAuthTries 3\nLoginGraceTime 30\nLogLevel VERBOSE\n')


def state_write(value, filename='status.json'):
    RUN.mkdir(mode=0o755, parents=True, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
        raise ValueError('Unsafe runtime directory')
    fd, name = tempfile.mkstemp(dir=RUN)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, sort_keys=True); stream.write('\n')
            stream.flush(); os.fsync(stream.fileno())
        os.chmod(name, 0o644)
        os.replace(name, RUN/filename)
    finally:
        if os.path.exists(name): os.unlink(name)


def observe_daemon(pidfile, executable, proc=Path('/proc')):
    """Read-only process observation; never substitutes for connection tests."""
    try:
        if not pidfile.is_file(): return {'state': 'not-recorded'}
        text = pidfile.read_text().strip()
        if len(text) > 10 or not text.isdigit() or int(text) <= 0:
            return {'state': 'invalid-pid-file'}
        pid = int(text); folder = proc/str(pid)
        if not folder.is_dir(): return {'state': 'not-running', 'pid': pid}
        try:
            actual = (folder/'exe').readlink()
            matches = actual == Path(executable).resolve()
            return {'state': 'running' if matches else 'executable-mismatch', 'pid': pid}
        except PermissionError:
            return {'state': 'present-unverified', 'pid': pid}
    except OSError:
        return {'state': 'unobservable'}


def storage_ready():
    path = secure('/run/comos/storage.state')
    return 'STATE=READY' in path.read_text().splitlines()


def storage_policy(profile, cmdline):
    values = {}
    for line in profile.splitlines():
        if not line or line.startswith('#'): continue
        key, value = line.split('=', 1)
        if key in values: raise ValueError('Duplicate storage policy field')
        values[key] = value
    if (values.get('COMOS_PROFILE') != 'comos-s-physical'
            or values.get('COMOS_STORAGE_MODE') != 'partuuid-explicit'
            or values.get('COMOS_DATA_VOLATILE_FALLBACK') != 'no'):
        raise ValueError('Invalid physical storage policy')
    part = str(uuid.UUID(values['COMOS_DATA_PARTUUID']))
    fsuuid = str(uuid.UUID(values['COMOS_DATA_FS_UUID']))
    if part == '8a0c940c-06d2-46eb-9fa1-0fc905c04e01': raise ValueError('Data aliases root partition')
    for key, expected in [('comos.data_partuuid', part), ('comos.data_fsuuid', fsuuid)]:
        occurrences = [word.split('=', 1)[1] for word in cmdline.split() if word.startswith(key+'=')]
        if len(occurrences) > 1 or (occurrences and occurrences[0] != expected):
            raise ValueError('Kernel parameter cannot override sealed storage authority')
    return part, fsuuid


def prepare_data(data=Path('/data')):
    if recovery() or not storage_ready(): raise ValueError('Authorized persistent data required')
    secure(data, directory=True)
    secure(data/'identity', directory=True)
    entries = [('operator', 1001, 1001), ('jobs', 1002, 1002),
               ('state', 0, 0), ('state/system-generations', 0, 0), ('identity/ssh', 0, 0)]
    # Inspect every existing path before creating anything; never repair or chown existing data.
    for name, uid, gid in entries:
        path = data/name
        if path.exists() or path.is_symlink():
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o700):
                raise ValueError('Existing state directory has incompatible authority: '+name)
    for name, uid, gid in entries:
        path = data/name
        if not path.exists():
            path.mkdir(mode=0o700); os.chown(path, uid, gid)
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(descriptor)
            finally: os.close(descriptor)


def development_policy(profile, dev_config, cmdline):
    data_part, _ = storage_policy(profile, cmdline)
    values = {}
    for line in dev_config.splitlines():
        if not line or line.startswith('#'): continue
        key, value = line.split('=', 1)
        if key in values: raise ValueError('Duplicate development policy field')
        values[key] = value
    exact(values, ['COMOS_DEV_MODE', 'COMOS_DEV_DEVICE', 'COMOS_DEV_PARTUUID',
                   'COMOS_DEV_FS_UUID', 'COMOS_DEV_UID', 'COMOS_DEV_GID'])
    if (values['COMOS_DEV_MODE'] != 'partuuid-explicit' or values['COMOS_DEV_DEVICE']
            or values['COMOS_DEV_UID'] != '1001' or values['COMOS_DEV_GID'] != '1001'):
        raise ValueError('Explicit server operator development authority required')
    part = str(uuid.UUID(values['COMOS_DEV_PARTUUID']))
    fsuuid = str(uuid.UUID(values['COMOS_DEV_FS_UUID']))
    if part in (data_part, '8a0c940c-06d2-46eb-9fa1-0fc905c04e01'):
        raise ValueError('Development aliases protected data or root')
    for key, expected in [('comos.dev_partuuid', part), ('comos.dev_fsuuid', fsuuid)]:
        occurrences = [word.split('=', 1)[1] for word in cmdline.split() if word.startswith(key+'=')]
        if len(occurrences) > 1 or (occurrences and occurrences[0] != expected):
            raise ValueError('Kernel parameter cannot override sealed development authority')
    return part, fsuuid


def recovery():
    return 'comos.mode=recovery' in Path('/proc/cmdline').read_text().split()


def resolver_write(servers):
    # /etc/resolv.conf in the candidate points here, outside the protected root.
    # DHCP strings have already been parsed as addresses; never accept directives.
    secure(RESOLVER.parent, directory=True)
    if RESOLVER.exists() or RESOLVER.is_symlink():
        secure(RESOLVER)
    fd, name = tempfile.mkstemp(dir=RESOLVER.parent, prefix='.comos-resolv-')
    try:
        with os.fdopen(fd, 'w') as stream:
            stream.write('# Managed by COMOS-S DHCP; volatile lease state.\n')
            for server in servers:
                stream.write('nameserver '+server+'\n')
            stream.flush(); os.fsync(stream.fileno())
        os.chmod(name, 0o644)
        os.replace(name, RESOLVER)
    finally:
        if os.path.exists(name): os.unlink(name)


def network_device(config):
    name = config['network']['interface']
    actual = Path('/sys/class/net')/name/'address'
    if actual.read_text().strip() != config['network']['mac']:
        raise ValueError('Authorized interface MAC mismatch')
    return name


def start(config):
    if any((RUN/name).exists() for name in ('sshd.pid', 'dhcp.pid')):
        raise ValueError('Existing daemon state; stop explicitly before restarting')
    state_write({'state': 'STARTING', 'network': 'disabled', 'ssh': 'disabled'})
    command(['/usr/sbin/nft', '-f', '-'], input=firewall(config, closed=True), text=True)
    if recovery():
        state_write({'state': 'RECOVERY', 'network': 'disabled', 'ssh': 'disabled'}); return
    if not config['network']['enabled']:
        state_write({'state': 'LOCAL_ONLY', 'network': 'disabled', 'ssh': 'disabled'}); return
    name = network_device(config)
    # Validate all SSH prerequisites before opening a management port.
    if config['ssh']['enabled']:
        if not storage_ready(): raise ValueError('SSH requires verified persistent storage')
        secure('/data/identity/ssh/ssh_host_ed25519_key', 0o600)
        for user in config['ssh'].get('users', ['operator']):
            key = '/etc/comos/authorized_keys/'+user
            secure(key, 0o644)
            command(['/usr/bin/ssh-keygen', '-l', '-f', key], stdout=subprocess.DEVNULL)
        runtime_config = RUN/'sshd_config'; runtime_config.write_text(ssh_config(config)); runtime_config.chmod(0o600)
        Path('/run/sshd').mkdir(mode=0o755, exist_ok=True)
        command(['/usr/sbin/sshd', '-t', '-f', str(runtime_config)])
    resolver_write([])
    state_write({'state': 'NO_LEASE', 'dns': []}, 'network.json')
    command(['/usr/sbin/nft', '-f', '-'], input=firewall(config), text=True)
    command(['/sbin/ip', 'link', 'set', 'dev', name, 'up'])
    command(['/sbin/udhcpc', '-b', '-i', name, '-p', str(RUN/'dhcp.pid'), '-s', '/usr/lib/comos/dhcp-event'])
    if config['ssh']['enabled']: command(['/usr/sbin/sshd', '-f', str(RUN/'sshd_config')])
    state_write({'state': 'STARTED', 'network': 'dhcp-requested', 'ssh': 'started' if config['ssh']['enabled'] else 'disabled',
                 'acceptance': 'startup commands completed; connectivity/authentication not inferred'})


def stop(config):
    # Close admissions before stopping daemons; failure is visible to caller.
    command(['/usr/sbin/nft', '-f', '-'], input=firewall(config, closed=True), text=True)
    for pid, executable in [('sshd.pid', '/usr/sbin/sshd'), ('dhcp.pid', '/sbin/udhcpc')]:
        if (RUN/pid).exists():
            command(['/sbin/start-stop-daemon', '--stop', '--oknodo', '--pidfile', str(RUN/pid), '--exec', executable])
    if config['network']['enabled']:
        name = network_device(config)
        command(['/sbin/ip', '-4', 'addr', 'flush', 'dev', name])
        command(['/sbin/ip', 'link', 'set', 'dev', name, 'down'])
        resolver_write([])
        state_write({'state': 'STOPPED', 'dns': []}, 'network.json')
    state_write({'state': 'STOPPED', 'network': 'disabled', 'ssh': 'disabled'})


def lease(config, event, environ):
    if recovery() or not config['network']['enabled']: raise ValueError('Lease without network authority')
    name = network_device(config)
    if environ.get('interface') != name: raise ValueError('Lease for unauthorized interface')
    if event not in ('deconfig', 'bound', 'renew'): raise ValueError('Unknown DHCP event')
    address = None; routes = []; servers = []
    if event != 'deconfig':
        address = ipaddress.IPv4Interface(environ['ip']+'/'+environ['subnet'])
        if address.ip.is_multicast or address.ip.is_unspecified or address.ip.is_loopback:
            raise ValueError('Invalid DHCP address')
        for router in environ.get('router', '').split():
            ip = ipaddress.IPv4Address(router)
            if ip not in address.network or ip == address.ip: raise ValueError('Invalid DHCP gateway')
            routes.append(str(ip))
        if len(routes) > 1: raise ValueError('Ambiguous DHCP gateways')
        for candidate in environ.get('dns', '').split():
            server = ipaddress.IPv4Address(candidate)
            if server.is_unspecified or server.is_loopback or server.is_multicast or str(server) == '255.255.255.255':
                raise ValueError('Invalid DHCP DNS server')
            if str(server) not in servers: servers.append(str(server))
        if len(servers) > 3: raise ValueError('Too many DHCP DNS servers')
    # Validate the entire lease before modifying addresses, routes or resolver.
    command(['/sbin/ip', '-4', 'addr', 'flush', 'dev', name])
    if address:
        command(['/sbin/ip', 'addr', 'add', str(address), 'dev', name])
        if routes: command(['/sbin/ip', 'route', 'replace', 'default', 'via', routes[0], 'dev', name])
    resolver_write(servers)
    state_write({'state': 'NETWORK_READY' if address else 'NETWORK_LOST', 'network': event,
                 'address': str(address) if address else None, 'gateways': routes, 'dns': servers,
                 'acceptance': 'lease applied; DNS/HTTPS/remote reachability unverified'}, 'network.json')


def run_service(config, name):
    service = next((s for s in config['services'] if s['name'] == name), None)
    if not service: raise ValueError('Service not authorized')
    if recovery() or not storage_ready(): raise ValueError('Service requires normal mode and persistent storage')
    secure(service['argv'][0])
    def restrict():
        os.setgroups([]); os.setgid(1002); os.setuid(1002); os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (service['memory_mib']*1024**2,)*2)
        resource.setrlimit(resource.RLIMIT_CPU, (service['timeout_seconds'],)*2)
    result = subprocess.run(service['argv'], cwd='/', env={'PATH': '/usr/bin:/bin', 'LANG': 'C'},
                            preexec_fn=restrict, timeout=service['timeout_seconds'], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Current qualified command has bounded output; do not retain untrusted service text in root logs.
    state_write({'state': 'SERVICE_COMPLETED', 'service': name, 'exit_code': result.returncode}, 'service.json')


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['validate', 'status', 'storage-check', 'development-check', 'prepare-data', 'start', 'stop', 'service', 'dhcp-bound', 'dhcp-renew', 'dhcp-deconfig'])
    parser.add_argument('name', nargs='?'); args = parser.parse_args()
    try:
        config = load()
        if args.action == 'validate': print('Policy valid; no authority activated'); return
        if args.action == 'status':
            status = json.loads((RUN/'status.json').read_text()) if (RUN/'status.json').is_file() else {'state': 'NOT_STARTED'}
            status['lease'] = json.loads((RUN/'network.json').read_text()) if (RUN/'network.json').is_file() else {'state': 'NO_LEASE'}
            status['last_service'] = json.loads((RUN/'service.json').read_text()) if (RUN/'service.json').is_file() else None
            status['processes'] = {name: observe_daemon(RUN/pidfile, executable)
                                   for name, pidfile, executable in [('ssh', 'sshd.pid', '/usr/sbin/sshd'),
                                                                    ('dhcp', 'dhcp.pid', '/sbin/udhcpc')]}
            print(json.dumps(status, sort_keys=True)); return
        if os.geteuid() != 0: raise ValueError('Operational changes require explicit local root authority')
        if args.action == 'storage-check':
            secure('/etc/comos/profile.conf')
            storage_policy(Path('/etc/comos/profile.conf').read_text(), Path('/proc/cmdline').read_text())
        elif args.action == 'development-check':
            secure('/etc/comos/profile.conf'); secure('/etc/comos/devarea.conf')
            development_policy(Path('/etc/comos/profile.conf').read_text(),
                               Path('/etc/comos/devarea.conf').read_text(), Path('/proc/cmdline').read_text())
        elif args.action == 'prepare-data': prepare_data()
        elif args.action == 'start': start(config)
        elif args.action == 'stop': stop(config)
        elif args.action == 'service': run_service(config, args.name)
        else: lease(config, args.action.removeprefix('dhcp-'), os.environ)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        if os.geteuid() == 0 and args.action == 'service':
            state_write({'state': 'SERVICE_FAILED', 'service': args.name, 'cause': type(exc).__name__}, 'service.json')
        elif os.geteuid() == 0 and args.action not in ('validate', 'status'):
            # Report the error while attempting to close management admission.
            try:
                command(['/usr/sbin/nft', '-f', '-'], input=firewall({}, closed=True), text=True)
                state_write({'state': 'FAILED', 'cause': type(exc).__name__})
            except (OSError, ValueError, KeyError, subprocess.SubprocessError): pass
        sys.exit('REFUSED: '+str(exc))
