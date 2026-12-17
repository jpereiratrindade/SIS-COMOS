#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Print a proposed installation layout. Never opens a device or applies changes."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'foundation/python'))
from install_plan import plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--destination-serial', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(plan(json.loads(args.inventory.read_text()), args.destination_serial), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, 'REFUSED: '+str(exc)+'\n')


if __name__ == '__main__':
    main()
