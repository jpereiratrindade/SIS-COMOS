#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
import argparse
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'foundation/python'))
import elf_closure
p=argparse.ArgumentParser(description='Check target ELF closure without executing target code')
p.add_argument('--target',required=True,type=Path)
p.add_argument('--entry',required=True,action='append')
a=p.parse_args()
try:
    result=elf_closure.verify(a.target,a.entry)
except (OSError,ValueError) as error:
    sys.exit('REFUSED: '+str(error))
print(f'PASS: {len(result)} target ELF files resolved (not a runtime test)')
