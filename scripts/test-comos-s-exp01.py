#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Bounded host regression suite. No Buildroot packages, QEMU, devices or host services."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from zoneinfo import ZoneInfo
ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence',type=Path,default=ROOT/'build/comos-s-exp01-checks')
    args=parser.parse_args()
    destination=args.evidence.resolve()
    if destination.exists() and any(destination.iterdir()):
        parser.error('Preserve existing evidence; choose a new empty directory')
    destination.mkdir(parents=True,exist_ok=True)
    tests=[('foundation',['bash','scripts/test-comos-foundation.sh'])]
    for name in ('build-state','parts-build','contract-engine','legacy-contract','server-runtime','system-generations','server-provision','server-profile','elf-closure','part-image','native','install-plan','cdk-status'):
        tests.append((name,['python3','-B','tests/comos/'+name+'-test.py']))
    tests.append(('native-userns',['unshare','-Urmpf','--mount-proc','python3','-B','tests/comos/native-test.py']))
    tests.append(('incremental-v1',['python3','-B','build-system/tests/test_incremental.py']))
    tests.append(('firewall-netns',['unshare','-Urn','python3','-B','tests/comos/server-firewall-netns-test.py']))
    checker=shutil.which('grub2-script-check') or shutil.which('grub-script-check')
    if checker: tests.append(('grub-syntax',[checker,'board/comos-s-physical/grub.cfg']))
    for path in sorted((ROOT/'board/comos-s-physical').rglob('*')):
        if path.is_file() and path.read_bytes().startswith(b'#!/bin/sh'):
            tests.append(('shell-'+str(path.relative_to(ROOT/'board/comos-s-physical')).replace('/','-'),['sh','-n',str(path)]))
    summary={'schema':'comos.host.validation.v1','experiment':'COMOS-S-EXP01','timestamp':datetime.now(ZoneInfo('America/Sao_Paulo')).isoformat(),
             'scope':'host-only; firewall isolated in disposable network namespace', 'checks':[],
             'virtual_acceptance':'not assessed by this host-only suite; consult separate UEFI evidence',
             'physical_acceptance':'not assessed by this host-only suite; requires separate physical evidence'}
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',COMOS_TEST_PARENT_NETNS=os.readlink('/proc/self/ns/net'))
    failures=0
    for name,command in tests:
        result=subprocess.run(command,cwd=ROOT,env=env,capture_output=True,text=True)
        output=result.stdout+result.stderr
        log=destination/(name+'.log');log.write_text(output)
        skipped=sum(int(n) for n in re.findall(r'skipped=(\d+)',output))
        count=sum(int(n) for n in re.findall(r'Ran (\d+) tests?',output))
        count+=sum(int(n) for n in re.findall(r'test result: ok\. (\d+) passed;',output))
        summary['checks'].append(dict(name=name,exit_code=result.returncode,tests=count,skipped=skipped,log=log.name))
        failures+=bool(result.returncode)
        print(name+': '+('PASS' if result.returncode==0 else 'FAIL')+(f' ({skipped} skipped)' if skipped else ''),flush=True)
    summary['state']='failed' if failures else 'host-checks-passed'
    summary['tests']=sum(c['tests'] for c in summary['checks'])
    summary['skipped']=sum(c['skipped'] for c in summary['checks'])
    (destination/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    return bool(failures)


if __name__=='__main__':sys.exit(main())
