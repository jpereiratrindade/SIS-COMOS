#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Exact repository-only root artifact: RAM update -> normal boot -> real reboot.

All devices are private files. Reuses physical PARTUUID/FSUUID/serial only inside
an isolated QEMU process; does not open physical devices or bridge networking.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('m1',ROOT/'tests/comos/m1-qemu-verify.py')
m1=importlib.util.module_from_spec(spec);spec.loader.exec_module(m1)
spec=importlib.util.spec_from_file_location('sdk',ROOT/'scripts/comos-s-native-sdk.py')
sdk=importlib.util.module_from_spec(spec);spec.loader.exec_module(sdk)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle',type=Path,required=True)
    parser.add_argument('--evidence',type=Path,required=True)
    parser.add_argument('--tamper-payload',action='store_true')
    parser.add_argument('--repository-layout',action='store_true',help='Qualify repository layout and empty catalog persistence')
    args=parser.parse_args()
    if args.evidence.exists():parser.error('Preserve previous evidence')
    args.evidence.mkdir(parents=True)
    bundle=args.bundle.resolve();context=json.loads((bundle/'context.json').read_text())
    host=ROOT/'output/comos-s-physical-m1/host'
    code,firmware=m1.find_ovmf()
    def read(path):return m1.debugfs_cat(ROOT/'build/comos-5p-system/root-before.ext2',path)
    def config(text):return dict(line.split('=',1) for line in text.splitlines() if line and not line.startswith('#'))
    profile=config(read('/etc/comos/profile.conf'));devconf=config(read('/etc/comos/devarea.conf'))
    with tempfile.TemporaryDirectory(prefix='comos-pkg-maintenance-qemu-') as tmp:
        work=Path(tmp);tree=work/'data';tree.mkdir()
        (tree/'.comos-s-layout').write_text('COMOS_S_DATA_V1\n')
        for name in ('identity','identity/ssh','state','state/system-generations','operator','server','jobs'):
            (tree/name).mkdir(mode=0o700,exist_ok=True)
        (tree/'identity').chmod(0o755)
        subprocess.run(['ssh-keygen','-q','-t','ed25519','-N','','-f',str(tree/'identity/ssh/ssh_host_ed25519_key')],check=True)
        shutil.copytree(bundle/'payload',tree/context['payload_relative'])
        if args.tamper_payload:
            with (tree/context['payload_relative']/'root-after.ext2.gz').open('r+b') as stream:
                stream.write(b'INVALID')
        shutil.copytree(ROOT/'build/comos-repo-official-01/repo',tree/'pkg-repo')
        (tree/'pkg-repo-runtime').mkdir(mode=0o755)
        dev=work/'dev';dev.mkdir()
        (dev/'.comos-dev-layout').write_text('COMOS_DEV_AREA_V1\n')
        for name in ('projects','packages'):(dev/name).mkdir(mode=0o700)
        sdk.prepare(ROOT/'output/qemu-x86_64-comos-s-shared/host/opt/ext-toolchain',dev/'toolchains')
        for name in ('data.ext4','dev.ext4'):
            with (work/name).open('xb') as stream:stream.truncate(1024**3)
        script='''set -eu
chown -hR 0:0 "$1" "$2"
chmod 0755 "$1" "$2"
chown 1001:1001 "$1/operator" "$2/projects" "$2/packages"
chown 1000:1000 "$1/server"
chown 1002:1002 "$1/jobs"
"$3" -q -F -m 0 -L COMOS_S_DATA -U "$4" -d "$1" "$5"
"$3" -q -F -m 0 -L COMOS_DEV -U "$6" -d "$2" "$7"
'''
        subprocess.run([str(host/'bin/fakeroot'),'--','sh','-c',script,'sh',str(tree),str(dev),
             str(host/'sbin/mkfs.ext4'),profile['COMOS_DATA_FS_UUID'],str(work/'data.ext4'),
             devconf['COMOS_DEV_FS_UUID'],str(work/'dev.ext4')],check=True)
        shutil.copyfile(ROOT/'build/comos-ab-migration-01/esp-before.vfat',work/'esp.vfat')
        mcopy=str(host/'bin/mcopy');mmd=str(host/'bin/mmd')
        for directory in ('::/EFI/COMOS','::/EFI/COMOS/pkg-maintenance'):
            subprocess.run([mmd,'-i',str(work/'esp.vfat'),directory],check=True)
        subprocess.run([mcopy,'-o','-i',str(work/'esp.vfat'),str(bundle/'maintenance-bootx64.efi'),'::/EFI/BOOT/bootx64.efi'],check=True)
        for source,destination in [('bzImage','bzImage'),('initramfs.cpio.gz','initramfs.cpio.gz'),('grubenv','grubenv')]:
            subprocess.run([mcopy,'-i',str(work/'esp.vfat'),str(bundle/source),'::/EFI/COMOS/pkg-maintenance/'+destination],check=True)
        subprocess.run([mcopy,'-o','-i',str(work/'esp.vfat'),str(bundle/'maintenance-grub.cfg'),'::/EFI/BOOT/grub.cfg'],check=True)
        cfg=work/'genimage.cfg'
        (work/'root-before.ext2').symlink_to(ROOT/'build/comos-5p-system/root-before.ext2')
        cfg.write_text(f'''image disk.img {{
 hdimage {{ partition-table-type = "gpt" }}
 partition esp {{ image = "esp.vfat" offset = 1M partition-type-uuid = U partition-uuid = {context['esp_partuuid']} }}
 partition system {{ image = "root-before.ext2" size = 4G partition-type-uuid = 44479540-f297-41b2-9af7-d131d5f0458a partition-uuid = {context['root_partuuid']} }}
 partition data {{ image = "data.ext4" partition-type-uuid = 0fc63daf-8483-4772-8e79-3d69d8477de4 partition-uuid = {context['data_partuuid']} }}
 partition development {{ image = "dev.ext4" partition-type-uuid = 0fc63daf-8483-4772-8e79-3d69d8477de4 partition-uuid = {devconf['COMOS_DEV_PARTUUID']} }}
}}
''')
        (work/'empty-root').mkdir()
        subprocess.run([str(host/'bin/genimage'),'--rootpath',str(work/'empty-root'),'--tmppath',str(work/'gen-tmp'),
            '--inputpath',str(work),'--outputpath',str(work),'--config',str(cfg)],check=True,capture_output=True,
            env=dict(os.environ,PATH=str(host/'bin')+':'+str(host/'sbin')+':'+os.environ['PATH']))
        with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
        keys=work/'known_hosts';pub=(tree/'identity/ssh/ssh_host_ed25519_key.pub').read_text().split()
        keys.write_text(f'[127.0.0.1]:{port} {pub[0]} {pub[1]}\n')
        variables=work/'OVMF_VARS.fd';shutil.copyfile(firmware,variables)
        cmd=m1.qemu_cmd(code,variables,work/'disk.img',False,True)
        drive=next(value for value in cmd if 'if=virtio,format=raw' in value)
        cmd[cmd.index(drive)]=drive.replace('if=virtio,','if=none,id=osdisk,')
        cmd += ['-device','virtio-blk-pci,drive=osdisk,serial='+context['serial']]
        cmd[cmd.index('-nic')+1]=f'user,model=e1000,mac=0c:54:a5:bd:15:07,hostfwd=tcp:127.0.0.1:{port}-:22'
        def ssh(command):
            proc=subprocess.run(['ssh','-oBatchMode=yes','-oConnectTimeout=5','-oStrictHostKeyChecking=yes',
                '-oUserKnownHostsFile='+str(keys),'-p',str(port),'operator@127.0.0.1',command],
                capture_output=True,text=True,timeout=60)
            if proc.returncode:raise RuntimeError(proc.stdout+proc.stderr)
            return proc.stdout
        with m1.SerialSession(cmd,args.evidence/'serial.log',600) as vm:
            match,_=vm.wait_for(rb'COMOS_PKG_ROOT_UPDATE_(UPDATED|FAILED)|[A-Za-z0-9._-]+ login: ')
            expected=b'FAILED' if args.tamper_payload else b'UPDATED'
            if match[1]!=expected:raise RuntimeError('Unexpected RAM update result; see serial evidence')
            vm.wait_for(m1.LOGIN_RE)
            if args.tamper_payload:
                script=('import os,hashlib; f=os.open("/dev/vda2",os.O_RDONLY); h=hashlib.sha256(); '
                        'n=1536*1024*1024\nwhile n:\n b=os.read(f,min(n,1024*1024)); '
                        'h.update(b); n-=len(b)\nos.close(f); print(h.hexdigest())')
                import shlex
                for _ in range(30):
                    try:actual=ssh('sudo -n python3 -c '+shlex.quote(script)).strip();break
                    except RuntimeError:time.sleep(0.5)
                else:raise RuntimeError('Original SSH did not return after refused update')
                receipt=json.loads((bundle/'receipt.json').read_text())
                assert actual==receipt['root_before_sha256']
                ssh('sudo -n poweroff');vm.wait_poweroff()
            else:
                finish_success(vm,ssh,args.repository_layout,args.evidence)
        subprocess.run([mcopy,'-o','-i',str(work/'disk.img')+'@@1048576','::/EFI/BOOT/grub.cfg',str(work/'restored-grub.cfg')],check=True)
        assert (work/'restored-grub.cfg').read_bytes()==(bundle/'original-grub.cfg').read_bytes()
        subprocess.run([mcopy,'-o','-i',str(work/'disk.img')+'@@1048576','::/EFI/BOOT/bootx64.efi',str(work/'restored-bootx64.efi')],check=True)
        assert (work/'restored-bootx64.efi').read_bytes()==(bundle/'original-bootx64.efi').read_bytes()
    result={'schema':'comos.pkg.maintenance.qemu.v1','state':'PASS','exact_root_artifact':True,
            'offline_ram_update':not args.tamper_payload,'normal_boot_restored':True,
            'tampered_payload_refused_root_unchanged':args.tamper_payload,'physical_applied':False}
    if not args.tamper_payload:
        result.update(standard_client=True,repository_and_packages_survive_real_reboot=True,root_ro_after_reboot=True)
    if args.repository_layout and not args.tamper_payload:
        result.update(repository_layout=True,empty_official_catalog_survives_reboot=True,experimental_archive_preserved=True)
    (args.evidence/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))


def finish_success(vm,ssh,repository_layout=False,evidence=None):
    last_error=''
    for _ in range(30):
        try:
            state=json.loads(ssh('sudo -n cat /data/state/pkg-repository-01/result.json'));break
        except RuntimeError as exc:last_error=str(exc);time.sleep(0.5)
    else:raise RuntimeError('Normal SSH did not return: '+last_error)
    assert state['state']=='UPDATED',state
    ssh('set -eu; grep -q " / ext4 ro," /proc/mounts; '
        'comos-pkg repo-list http://10.0.2.15:8080; '
        'comos-pkg init --key /etc/comos/trust/packages/comos-official-exp01.pub.pem --signer comos-official-exp01; '
        'comos-pkg trust-add --key /etc/comos/trust/packages/comos-official-exp01.pub.pem '
        '--signer comos-official-exp01 --sha256 4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5; '
        'comos-pkg install-remote http://10.0.2.15:8080 comos-cdk-core --activate; '
        '/opt/comos-dev/packages/user-store/current/bin/comos-cdk-ext')
    if repository_layout:
        import base64,shlex
        payload=base64.b64encode((ROOT/'scripts/comos-pkg-repository-layout.py').read_bytes()).decode()
        ssh('printf %s '+shlex.quote(payload)+' | base64 -d > /data/operator/pkg-layout.py')
        pin=ssh('sha256sum /data/pkg-repo/index.json').split()[0]
        report=ssh('sudo -n python3 -B /data/operator/pkg-layout.py --apply --expected-index-sha256 '+pin)
        (evidence/'layout.json').write_text(report)
        empty=json.loads(ssh('. /data/operator/.config/comos-pkg/repository.env; comos-pkg repo-list "$COMOS_PKG_REPO_URL"'))
        assert empty['packages']==[]
        replay=json.loads(ssh('sudo -n python3 -B /data/operator/pkg-layout.py --apply --expected-index-sha256 '+pin))
        assert replay['replay']=='UNCHANGED'
    before=ssh('cat /proc/sys/kernel/random/boot_id').strip()
    # Reboot through the authenticated SSH channel, without console secrets.
    ssh('sudo -n reboot')
    vm.wait_for(m1.LOGIN_RE)
    for _ in range(30):
        try:after=ssh('cat /proc/sys/kernel/random/boot_id').strip();break
        except RuntimeError:time.sleep(0.5)
    else:raise RuntimeError('SSH did not return after persistence reboot')
    assert before!=after
    ssh('set -eu; comos-pkg repo-list http://10.0.2.15:8080; '
        '/opt/comos-dev/packages/user-store/current/bin/comos-cdk-ext; '
        'sudo -n /etc/init.d/S60comos-pkg-repo status; grep -q " / ext4 ro," /proc/mounts')
    if repository_layout:
        empty=json.loads(ssh('. /data/operator/.config/comos-pkg/repository.env; comos-pkg repo-list "$COMOS_PKG_REPO_URL"'))
        assert empty['packages']==[]
        ssh('set -eu; test -f /data/pkg-repo-experimental/exp01/nano-8.3.1-fc42.comos-pkg.tar; '
            'test -d /data/pkg-repo-staging/incoming; test -d /opt/comos-dev/pkg-build; '
            '/opt/comos-dev/packages/user-store/current/bin/comos-cdk-ext')
    ssh('sudo -n poweroff');vm.wait_poweroff()

if __name__=='__main__':main()
