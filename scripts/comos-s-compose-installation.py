#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Compose private filesystem components and a NEW regular installation image.

No block devices, host mounts, host services or physical deployment. Failed work
directories remain for inspection. Accepted USB artifacts are never modified.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
from installation import COMPONENTS, create_file, sha, validate_layout


def ownership(root, uid, gid):
    for path in [root, *root.rglob('*')]: os.chown(path, uid, gid, follow_symlinks=False)


def filesystem_images(work, host, plan):
    # Called only under a private host fakeroot process, never real root.
    if os.geteuid() != 0: raise ValueError('Private fakeroot metadata context required')
    data, dev = work/'data-tree', work/'dev-tree'
    ownership(data, 0, 0); ownership(dev, 0, 0)
    for name, uid in [('server', 1000), ('operator', 1001), ('jobs', 1002)]:
        ownership(data/name, uid, uid); (data/name).chmod(0o700)
    for name in ('projects', 'packages'):
        ownership(dev/name, 1001, 1001); (dev/name).chmod(0o700)
    parts = {p['name']: p for p in plan['partitions']}
    for name, tree, capacity, label in [('data', data, 512*1024**2, 'COMOS_S_DATA'),
                                         ('development', dev, 2*1024**3, 'COMOS_DEV')]:
        path = work/COMPONENTS[name]
        with path.open('xb') as stream: stream.truncate(capacity)
        subprocess.run([str(host/'sbin/mkfs.ext4'), '-q', '-F', '-m', '0',
                        '-E', 'root_owner=0:0,lazy_itable_init=1,lazy_journal_init=1',
                        '-L', label, '-U', parts[name]['fsuuid'], '-d', str(tree), str(path)], check=True)


def verify_sdk(directory, expected_manifest):
    if sha(directory/'manifest.json') != expected_manifest: raise ValueError('Sealed SDK manifest changed')
    manifest = json.loads((directory/'manifest.json').read_text())
    if manifest.get('source_tree_sha256') != '46e834f21f2fc4c37b2a57d7f7dcc508d602ed5f49bb5a35eb1dfaeea5b57555':
        raise ValueError('SDK source differs from the independently verified COMOS compiler')
    spec = importlib.util.spec_from_file_location('native_sdk', ROOT/'scripts/comos-s-native-sdk.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    actual = module.inventory(directory)
    actual.pop('manifest.json')
    if actual != manifest['payload_entries']: raise ValueError('SDK payload differs from its manifest')


def compose(binaries, host, inputs):
    binaries, host, inputs = binaries.absolute(), host.absolute(), inputs.absolute()
    output = binaries.parent
    if (output.parent != ROOT/'output' or binaries.name != 'images'
            or any(p.resolve() != p or p.is_symlink() for p in (binaries, host, inputs))):
        raise ValueError('Dedicated canonical build paths required')
    context = json.loads((inputs/'context.json').read_text())
    if context['schema'] != 'comos.install.context.v1' or context['state'] != 'PREPARED_ONLY':
        raise ValueError('Sealed installation context required')
    for path, expected in ((inputs/'plan.json', context['plan_sha256']),
                           (binaries/'bzImage', context['kernel_sha256']),
                           (inputs/'identity/ssh_host_ed25519_key', context['host_key_sha256']),
                           (inputs/'operator.sha512crypt', context['operator_hash_sha256'])):
        if path.is_symlink() or sha(path) != expected: raise ValueError('Sealed input integrity mismatch')
    plan = json.loads((inputs/'plan.json').read_text()); validate_layout(plan)
    sdk = Path(context['sdk_directory']); verify_sdk(sdk, context['sdk_manifest_sha256'])
    names = ['comos-s-esp.vfat', 'comos-s-data.ext4', 'comos-s-dev.ext4',
             'comos-s-installed.img', 'installation-manifest.json', 'installer']
    if any((binaries/name).exists() or (binaries/name).is_symlink() for name in names):
        raise ValueError('Preserve previously composed installation components')
    work = Path(tempfile.mkdtemp(prefix='.comos-installation-', dir=binaries))
    print('Preparing file-only installation generation:', work.name, flush=True)
    data, dev = work/'data-tree', work/'dev-tree'
    data.mkdir(mode=0o755); dev.mkdir(mode=0o755)
    (data/'.comos-s-layout').write_text('COMOS_S_DATA_V1\n')
    for name, mode in [('server', 0o700), ('operator', 0o700), ('jobs', 0o700),
                        ('state', 0o700), ('state/system-generations', 0o700),
                        ('identity', 0o755), ('identity/ssh', 0o700)]:
        (data/name).mkdir(mode=mode)
    shutil.copyfile(inputs/'identity/ssh_host_ed25519_key', data/'identity/ssh/ssh_host_ed25519_key')
    (data/'identity/ssh/ssh_host_ed25519_key').chmod(0o600)
    shutil.copyfile(inputs/'identity/ssh_host_ed25519_key.pub', data/'identity/ssh/ssh_host_ed25519_key.pub')
    (data/'operator/.profile').write_text('export COMOS_DEV_ROOT=/opt/comos-dev\n'
        'export PATH=/opt/comos-dev/toolchains/bin:/usr/sbin:/usr/bin:/sbin:/bin\n'
        'if [ -d /opt/comos-dev/projects ]; then\n'
        '    mkdir -p /opt/comos-dev/projects/.tmp\n'
        '    export TMPDIR=/opt/comos-dev/projects/.tmp\nfi\n')
    (data/'operator/.profile').chmod(0o600)
    (dev/'.comos-dev-layout').write_text('COMOS_DEV_AREA_V1\n')
    (dev/'projects').mkdir(mode=0o700); (dev/'packages').mkdir(mode=0o700)
    shutil.copytree(sdk, dev/'toolchains', symlinks=True)
    verify_sdk(dev/'toolchains', context['sdk_manifest_sha256'])
    subprocess.run([str(host/'bin/fakeroot'), '--', sys.executable, '-B', str(Path(__file__).resolve()),
                    '--binaries', str(binaries), '--host', str(host), '--inputs', str(inputs),
                    '--populate-filesystems', str(work)], check=True)
    esp_tree = work/'efi'; (esp_tree/'EFI/BOOT').mkdir(parents=True)
    shutil.copyfile(binaries/'efi-part/EFI/BOOT/bootx64.efi', esp_tree/'EFI/BOOT/bootx64.efi')
    root_part = next(p for p in plan['partitions'] if p['name'] == 'system')['partuuid']
    arguments = ('root=PARTUUID='+root_part+' rootwait ro rootflags=noload net.ifnames=0 biosdevname=0 '
                 'console=tty0 console=ttyS0,115200n8')
    grub = ('serial --unit=0 --speed=115200\nterminal_input console serial\nterminal_output console serial\n'
            'set default=0\nset timeout=5\n'
            "menuentry 'COMOS-S EXP02 development' {\n linux /bzImage "+arguments+'\n}\n'
            "menuentry 'COMOS-S EXP02 recovery (network and data disabled)' {\n linux /bzImage "+arguments+' comos.mode=recovery\n}\n')
    (esp_tree/'EFI/BOOT/grub.cfg').write_text(grub)
    esp = work/'comos-s-esp.vfat'
    with esp.open('xb') as stream: stream.truncate(512*1024**2)
    subprocess.run([str(host/'sbin/mkfs.vfat'), '-F', '32', '-n', 'COMOS_ESP', str(esp)], check=True)
    subprocess.run([str(host/'bin/mcopy'), '-i', str(esp), '-s', str(esp_tree/'EFI'), '::/'], check=True)
    subprocess.run([str(host/'bin/mcopy'), '-i', str(esp), str(binaries/'bzImage'), '::/bzImage'], check=True)
    # Buildroot creates this new candidate with its default filesystem UUID.
    # Bind the resulting filesystem to the reviewed plan before hashing it.
    system = next(p for p in plan['partitions'] if p['name'] == 'system')
    subprocess.run([str(host/'sbin/tune2fs'), '-U', system['fsuuid'],
                    str(binaries/'rootfs.ext2')], check=True)
    os.link(binaries/'rootfs.ext2', work/'rootfs.ext2')
    shutil.copyfile(binaries/'bzImage', work/'bzImage')
    artifacts = {}
    for name in list(COMPONENTS.values())+['bzImage']:
        path = work/name
        artifacts[name] = {'sha256': sha(path), 'size_bytes': path.stat().st_size}
    installer_code = {}
    for name in ['scripts/comos-s-install.py', 'foundation/python/installation.py']:
        target = work/'installer'/name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT/name, target)
        installer_code['installer/'+name] = sha(target)
    manifest = {'schema': 'comos.install.bundle.v1', 'profile': 'comos-s-development',
                'plan': plan, 'artifacts': artifacts,
                'installer_code': installer_code,
                'sdk_manifest_sha256': context['sdk_manifest_sha256'],
                'scope': 'candidate components only; virtual and physical acceptance separate',
                'filesystem_growth': 'physical offline installer expands data/development to partition capacity'}
    (work/'installation-manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    manifest_sha = sha(work/'installation-manifest.json')
    create_file(work, work/'comos-s-installed.img', manifest_sha)
    for name in names:
        if (work/name).is_dir(): shutil.copytree(work/name, binaries/name)
        else: os.link(work/name, binaries/name)
    print(json.dumps({'state': 'file-image-and-components-created', 'manifest_sha256': manifest_sha,
                      'physical_installation': False, 'virtual_acceptance': False}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binaries', type=Path, required=True)
    parser.add_argument('--host', type=Path, required=True)
    parser.add_argument('--inputs', type=Path, required=True)
    parser.add_argument('--populate-filesystems', type=Path)
    args = parser.parse_args()
    try:
        if args.populate_filesystems:
            filesystem_images(args.populate_filesystems, args.host, json.loads((args.inputs/'plan.json').read_text()))
        else: compose(args.binaries, args.host, args.inputs)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, 'COMPOSITION FAILED: '+str(exc)+'\n')


if __name__ == '__main__': main()
