#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build a private file-only candidate from a verified installed RO root snapshot.

Preserve installed tools and credentials; overlay explicitly inventoried M1
artifacts and reviewed Foundation sources. Never mounts or writes a device.
This snapshot-derived candidate is distinct from a full reproducible parts build.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def sha(path):
    with path.open('rb') as stream: return hashlib.file_digest(stream, 'sha256').hexdigest()


def read(image, path):
    return subprocess.run(['debugfs', '-R', 'cat '+path, str(image)], capture_output=True, check=True).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-rootfs', type=Path, required=True)
    parser.add_argument('--m1-output', type=Path, default=ROOT/'output/comos-s-physical-m1')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    base = args.base_rootfs.resolve()
    if not base.is_file() or base.is_symlink(): parser.error('Regular snapshot required')
    out = args.output.resolve()
    if out.exists(): parser.error('Preserve previous candidate')
    out.mkdir(mode=0o700, parents=True)
    images = out/'images'; images.mkdir()
    image = images/'rootfs.ext2'
    subprocess.run(['cp', '--reflink=auto', '--sparse=always', str(base), str(image)], check=True)
    image.chmod(0o600)
    stage = out/'overlay'; stage.mkdir()
    artifacts = {}

    def add(source, dest=None):
        source = Path(source)
        dest = dest or str(source.relative_to(args.m1_output/'target'))
        if source.is_symlink():
            artifacts[dest] = {'symlink': source.readlink().as_posix()}
        else:
            target = stage/dest
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
            mode = 0o755 if source.stat().st_mode & 0o111 else 0o644
            target.chmod(mode)
            artifacts[dest] = {'sha256': sha(target), 'mode': mode}

    target = args.m1_output/'target'
    for pattern in ('usr/lib/libpython3.14.so*', 'usr/lib/libz.so*', 'usr/lib/libcap.so*',
                    'usr/lib/libncursesw.so*', 'usr/bin/tput', 'usr/bin/infocmp',
                    'usr/bin/chronyc', 'usr/sbin/chronyd',
                    'usr/lib/python3.14/lib-dynload/zlib*.so'):
        matches = sorted(target.glob(pattern))
        if not matches: raise ValueError('Missing M1 artifact: '+pattern)
        for path in matches: add(path)
    for path in sorted((target/'usr/share/terminfo').rglob('*')):
        if path.is_file() or path.is_symlink(): add(path)
    for name in ('usr/share/keymaps/br-abnt2.bmap', 'usr/share/keymaps/i386/qwerty/br-abnt2.map.gz'):
        add(target/name)
    for name in ('S05keymap', 'S36comos-log', 'S37comos-roles', 'S49chronyd'):
        add(ROOT/'board/comos-s-physical/rootfs-overlay/etc/init.d'/name, 'etc/init.d/'+name)
    for name in ('chrony.conf', 'default/syslogd'):
        add(ROOT/'board/comos-s-physical/rootfs-overlay/etc'/name, 'etc/'+name)
    add(ROOT/'package/comos-pkg/S60comos-pkg-repo', 'etc/init.d/S60comos-pkg-repo')
    add(ROOT/'board/comos-common/rootfs/usr/bin/comos-status', 'usr/bin/comos-status')
    for name in ('pkg_manager.py', 'pkg_repo.py', 'elf_closure.py', 'dev_workspace.py',
                 'server_runtime.py', 'server_roles.py'):
        add(ROOT/'foundation/python'/name, 'usr/lib/comos/'+name)
    for name in ('comos-pkg', 'comos-pkg-repo', 'comos-cdk'):
        add(ROOT/'foundation/tools'/name, 'usr/bin/'+name)
    observe = out/'comos-observe'
    rustc = shutil.which('rustc') or str(Path.home()/'.cargo/bin/rustc')
    subprocess.run([rustc, '--edition=2021', '-D', 'warnings', '-O', '-C',
                    'linker='+str(args.m1_output.resolve()/'host/bin/x86_64-linux-gcc'),
                    str(ROOT/'foundation/tools/comos-observe.rs'), '-o', str(observe)], check=True)
    add(observe, 'usr/bin/comos-observe')

    def text(dest, value, mode=0o644):
        path = stage/dest; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value); path.chmod(mode)
        artifacts[dest] = {'sha256': sha(path), 'mode': mode}

    # Explicit transition candidate. Operator stays SSH-capable but loses broad
    # sudo; the same already authorized maintainer key is pinned for new roles.
    roles = {'admin': 1100, 'dev': 1101, 'normal': 1102}
    passwd = read(base, '/etc/passwd').decode()
    group = read(base, '/etc/group').decode()
    shadow = read(base, '/etc/shadow').decode()
    for role, uid in roles.items():
        if any(line.split(':')[0] == role or line.split(':')[2] == str(uid) for line in passwd.splitlines()):
            raise ValueError('Role identity collision')
        if any(line.split(':')[0] == role or line.split(':')[2] == str(uid) for line in group.splitlines()):
            raise ValueError('Role group collision')
        passwd += f'{role}:x:{uid}:{uid}:COMOS {role}:/data/{role}:/bin/sh\n'
        group += f'{role}:x:{uid}:\n'
        shadow += f'{role}:*:0:0:99999:7:::\n'
    text('etc/passwd', passwd)
    text('etc/group', group)
    text('etc/shadow', shadow, 0o600)
    text('etc/comos/roles.json', '{"schema":"comos.roles.v1"}\n')
    # Replace exactly the development-profile grant, keeping original base image
    # as recovery. No active machine account or sudo policy is changed here.
    text('etc/sudoers.d/comos-development', 'Defaults env_reset\nDefaults secure_path="/usr/sbin:/usr/bin:/sbin:/bin"\nadmin ALL=(ALL:ALL) NOPASSWD: ALL\n', 0o440)
    keys = read(base, '/etc/comos/authorized_keys/operator').decode()
    if not keys.strip() or not all(line.startswith('ssh-ed25519 ') for line in keys.splitlines()):
        raise ValueError('Expected provisioned Ed25519 maintainer key')
    for role in roles: text('etc/comos/authorized_keys/'+role, keys)
    config = json.loads(read(base, '/etc/comos/server.json'))
    config['ssh']['users'] = ['operator', *roles]
    config['repository'] = {'enabled': True, 'port': 8080}
    sys.path.insert(0, str(ROOT/'foundation/python'))
    import server_runtime
    server_runtime.validate(config)
    text('etc/comos/server.json', json.dumps(config, indent=2)+'\n')
    text('etc/default/comos-pkg-repo', 'COMOS_PKG_REPO_ENABLED=yes\n')
    text('etc/profile.d/comos-development.sh',
         'case "$(id -un)" in\n'
         'dev) export COMOS_DEV_ROOT=/opt/comos-dev/users/dev ;;\n'
         'operator) export COMOS_DEV_ROOT=/opt/comos-dev ;;\n'
         '*) unset COMOS_DEV_ROOT ;;\nesac\n'
         'export PATH=/opt/comos-dev/toolchains/bin:/usr/sbin:/usr/bin:/sbin:/bin\n')
    commands = []
    directories = set()
    for name in artifacts:
        for directory in (stage/name).relative_to(stage).parents:
            if str(directory) != '.': directories.add(directory.as_posix())
    for directory in sorted(directories, key=lambda p: (p.count('/'), p)):
        commands.append('mkdir /'+directory)
    for dest, info in artifacts.items():
        commands.append('rm /'+dest)
        if 'symlink' in info:
            commands.append('symlink /'+dest+' '+info['symlink'])
        else:
            commands += [f'write "{stage/dest}" /{dest}',
                         f'set_inode_field /{dest} mode 010{info["mode"]:04o}',
                         f'set_inode_field /{dest} uid 0', f'set_inode_field /{dest} gid 0']
    subprocess.run(['debugfs', '-w', str(image)], input='\n'.join(commands)+'\n',
                   text=True, capture_output=True, check=True)
    for dest, info in artifacts.items():
        if 'sha256' in info and hashlib.sha256(read(image, '/'+dest)).hexdigest() != info['sha256']:
            raise ValueError('Candidate readback failure: '+dest)
    shutil.copyfile(args.m1_output/'images/bzImage', images/'bzImage')
    (images/'efi-part/EFI/BOOT').mkdir(parents=True)
    shutil.copyfile(args.m1_output/'images/efi-part/EFI/BOOT/bootx64.efi', images/'efi-part/EFI/BOOT/bootx64.efi')
    (out/'host').symlink_to(args.m1_output.resolve()/'host', target_is_directory=True)
    receipt = dict(schema='comos.5p.candidate.v1', physical_write=False,
                   source='installed RO snapshot plus explicit M1/source overlay',
                   base_sha256=sha(base), rootfs_sha256=sha(image), kernel_sha256=sha(images/'bzImage'),
                   artifacts=artifacts, roles=roles, operator_sudo=False,
                   maintainer_key_reused_for_roles=True, acceptance='NOT_YET_TESTED')
    (out/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
    # Receipt includes paths/hashes, never shadow contents or key material.
    print(json.dumps({key: receipt[key] for key in ('schema','physical_write','base_sha256','rootfs_sha256','acceptance')}, indent=2))


if __name__ == '__main__': main()
