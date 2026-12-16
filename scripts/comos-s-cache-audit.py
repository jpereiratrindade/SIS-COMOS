#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Read-only compatibility audit; never admits a cache or modifies old outputs."""
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'foundation/python'))
from part_contracts import effective
import build_state


def audit(output):
    output=Path(output).resolve()
    desired=effective(ROOT/'configs/comos_s_physical_x86_64_defconfig')
    actual=effective(output/'.config')
    differences=sorted(key for key,value in desired.items() if actual.get(key,'n')!=value)
    gaps=[]
    for fragment,pattern in [('board/comos-s-physical/linux.config','linux-*/.config'),('board/comos-s-physical/linux.fragment','linux-*/.config'),('board/comos-s-physical/busybox.fragment','busybox-*/.config')]:
        configs=list((output/'build').glob(pattern))
        if len(configs)!=1:gaps.append('missing/ambiguous '+pattern);continue
        compiled=effective(configs[0])
        gaps.extend(key for key,value in effective(ROOT/fragment).items() if compiled.get(key,'n')!=value)
    return dict(schema='comos.cache.audit.v1',source_output=str(output),destination_profile='comos-s-physical',
        configuration_difference_keys=differences,effective_fragment_gaps=sorted(set(gaps)),
        artifacts={name:build_state.sha(output/'images'/name) for name in ('bzImage','rootfs.ext2') if (output/'images'/name).is_file()},
        reusable=False,admission='not-admitted; profile-specific successful receipts required',
        reason='Effective profile differs; preserve the offline cache and configure a separate output',
        acceptance='read-only host inspection; no runtime acceptance')


if __name__=='__main__':
    try:print(json.dumps(audit(sys.argv[1] if len(sys.argv)>1 else ROOT/'output/qemu-x86_64-comos-s-shared'),indent=2))
    except (OSError,ValueError) as exc:sys.exit('REFUSED: '+str(exc))
