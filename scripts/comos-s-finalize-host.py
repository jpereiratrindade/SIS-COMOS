#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Finalize existing host tools before receipt hashing; build no target packages."""
from pathlib import Path
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[1]
output = Path(sys.argv[1]).absolute()
if output.parent != ROOT/'output' or output.resolve() != output or output.is_symlink():
    sys.exit('REFUSED: dedicated canonical output required')
subprocess.run(['make', '-C', str(ROOT/'.cache/buildroot-2026.08.1'),
                'O='+str(output), 'BR2_EXTERNAL='+str(ROOT), 'PACKAGES=',
                'host-patchelf', 'host-finalize'], check=True)
