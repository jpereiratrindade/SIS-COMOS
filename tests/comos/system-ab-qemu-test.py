#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Real UEFI/GRUB one-shot trial: failed B panics/reboots to A; healthy B confirms."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT/'foundation/python'))
import system_ab
spec = importlib.util.spec_from_file_location('m1', ROOT/'tests/comos/m1-qemu-verify.py')
m1 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'output/comos-s-physical-m1')
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    if args.evidence.exists(): parser.error('Preserve evidence')
    args.evidence.mkdir(parents=True)
    output = args.output.resolve()
    host = output/'host'
    code, firmware = m1.find_ovmf()
    with tempfile.TemporaryDirectory(prefix='comos-ab-qemu-') as tmp:
        work = Path(tmp)
        password = secrets.token_hex(12)
        data_uuid = str(uuid.uuid4())
        m1.build_test_disk(output, work, data_uuid, str(uuid.uuid4()), password)
        config = dict(schema='comos.system.ab.v1', esp_partuuid=str(uuid.uuid4()),
                      slots={'A': '8a0c940c-06d2-46eb-9fa1-0fc905c04e01', 'B': str(uuid.uuid4())})
        (work/'ab.json').write_text(json.dumps(config))
        for source, path, mode in [(ROOT/'foundation/python/system_ab.py', '/usr/lib/comos/system_ab.py', '0644'),
             (ROOT/'board/comos-s-physical/rootfs-overlay/etc/init.d/S99comos-ab-confirm', '/etc/init.d/S99comos-ab-confirm', '0755'),
             (work/'ab.json', '/etc/comos/ab.json', '0644')]:
            m1.debugfs_replace(work/'rootfs.ext2', path, source, mode)
        shutil.copyfile(work/'rootfs.ext2', work/'root-b.ext2')
        efi = work/'ab-efi'
        for slot in ('A', 'B'):
            (efi/'EFI/COMOS'/slot).mkdir(parents=True)
            shutil.copyfile(output/'images/bzImage', efi/'EFI/COMOS'/slot/'bzImage')
        (efi/'EFI/BOOT').mkdir(parents=True)
        shutil.copyfile(output/'images/efi-part/EFI/BOOT/bootx64.efi', efi/'EFI/BOOT/bootx64.efi')
        good_grub = system_ab.grub_config(config).replace('panic=10', 'panic=2')
        # First boot trials a deliberately unbootable init, not a fabricated result.
        bad_grub = good_grub.replace('comos.slot=B ', 'init=/comos-deliberately-missing-init comos.slot=B ')
        (efi/'EFI/BOOT/grub.cfg').write_text(bad_grub)
        (efi/'EFI/COMOS/grubenv').write_bytes(system_ab.encode_env('A', 'B'))
        cfg = work/'ab-genimage.cfg'
        cfg.write_text(f'''image ab-esp.vfat {{
  vfat {{ file EFI {{ image = "ab-efi/EFI" }} }}
  size = 64M
}}
image ab-disk.img {{
  hdimage {{ partition-table-type = "gpt" }}
  partition esp {{ image = "ab-esp.vfat" partition-type-uuid = U offset = 1M partition-uuid = {config['esp_partuuid']} }}
  partition system_a {{ image = "rootfs.ext2" partition-type-uuid = 44479540-f297-41b2-9af7-d131d5f0458a partition-uuid = {config['slots']['A']} }}
  partition system_b {{ image = "root-b.ext2" partition-type-uuid = 44479540-f297-41b2-9af7-d131d5f0458a partition-uuid = {config['slots']['B']} }}
  partition data {{ image = "comos-s-data.ext4" partition-type-uuid = 0fc63daf-8483-4772-8e79-3d69d8477de4 partition-uuid = {data_uuid} }}
}}
''')
        subprocess.run([str(host/'bin/genimage'), '--rootpath', str(work/'genimage-root'),
            '--tmppath', str(work/'ab-tmp'), '--inputpath', str(work), '--outputpath', str(work),
            '--config', str(cfg)], check=True, capture_output=True,
            env=dict(os.environ, PATH=str(host/'bin')+':'+str(host/'sbin')+':'+os.environ['PATH']))
        variables = work/'OVMF_VARS.fd'; shutil.copyfile(firmware, variables)
        disk = work/'ab-disk.img'
        with m1.SerialSession(m1.qemu_cmd(code, variables, disk, False, True),
                              args.evidence/'failed-trial-rollback.log', 180, allow_panic=True) as vm:
            vm.wait_for(rb'BOOT_IMAGE=/EFI/COMOS/B/bzImage')
            vm.wait_for(rb'Kernel panic')
            vm.wait_for(rb'BOOT_IMAGE=/EFI/COMOS/A/bzImage')
            vm.login_root(password)
            vm.run('fallback-root-a', 'grep -qw comos.slot=A /proc/cmdline; '
                   'grep -qw comos.trial=0 /proc/cmdline; '
                   'grep -qx STATE=READY /run/comos/storage.state; '
                   'echo AB_DATA_PRESERVED > /data/ab-witness; sync')
            vm.send('poweroff'); vm.wait_poweroff()
        envfile = work/'grubenv-read'
        def copy_from_esp():
            subprocess.run([str(host/'bin/mcopy'), '-o', '-i', str(disk)+'@@1048576',
                            '::/EFI/COMOS/grubenv', str(envfile)], check=True)
            return system_ab.decode_env(envfile.read_bytes())
        assert copy_from_esp() == {'saved_slot': 'A', 'trial_slot': ''}
        grub = work/'healthy-grub.cfg'; grub.write_text(good_grub)
        envfile.write_bytes(system_ab.encode_env('A', 'B'))
        for source, destination in [(grub, '::/EFI/BOOT/grub.cfg'), (envfile, '::/EFI/COMOS/grubenv')]:
            subprocess.run([str(host/'bin/mcopy'), '-o', '-i', str(disk)+'@@1048576', str(source), destination], check=True)
        with m1.SerialSession(m1.qemu_cmd(code, variables, disk, False, True),
                              args.evidence/'healthy-trial-confirm-reboot.log', 180) as vm:
            vm.login_root(password)
            vm.run('healthy-root-b', 'grep -qw comos.slot=B /proc/cmdline; '
                   'grep -qw comos.trial=1 /proc/cmdline; '
                   'grep -qx AB_DATA_PRESERVED /data/ab-witness; comos-status --json >/dev/null')
            vm.send('reboot'); vm.login_root(password)
            vm.run('confirmed-root-b-after-reboot', 'grep -qw comos.slot=B /proc/cmdline; '
                   'grep -qw comos.trial=0 /proc/cmdline; grep -qx AB_DATA_PRESERVED /data/ab-witness')
            vm.send('poweroff'); vm.wait_poweroff()
        assert copy_from_esp() == {'saved_slot': 'B', 'trial_slot': ''}
    report = dict(schema='comos.system.ab.qemu.v1', state='PASS',
                  failed_trial_panic_reboot_rollback=True, healthy_trial_confirmed=True,
                  confirmed_slot_survives_reboot=True, data_witness_preserved=True,
                  physical_migration=False, stalled_kernel_watchdog_accepted=False)
    (args.evidence/'summary.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__': main()
