#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Create a NEW regular image, or explicitly install a verified bundle OFFLINE.

install-disk permanently replaces all partitions on the manifest's serial-matched
disk. It refuses mounted/claimed devices. No interactive or automatic approval:
physical use requires separate human authorization of the concrete candidate.
"""
import argparse
import json
import subprocess
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'foundation/python'))
from installation import create_file, verify_file, preflight_disk, install_disk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    actions = parser.add_subparsers(dest='action', required=True)
    file_action = actions.add_parser('create-file', help='Only create a new sparse regular disk image')
    file_action.add_argument('--destination', type=Path, required=True)
    verify_action = actions.add_parser('verify-file', help='Read-only verification of GPT and component ranges')
    verify_action.add_argument('--destination', type=Path, required=True)
    actions.add_parser('preflight-disk', help='Read-only destination identity/use checks; no installation')
    physical = actions.add_parser('install-disk', help='DESTRUCTIVE: offline physical installation, explicit serial required')
    physical.add_argument('--authorize-erase-serial', required=True)
    args = parser.parse_args()
    try:
        if args.action == 'create-file': result = create_file(args.bundle, args.destination, args.manifest_sha256)
        elif args.action == 'verify-file': result = verify_file(args.bundle, args.destination, args.manifest_sha256)
        elif args.action == 'preflight-disk':
            _, bundle, _, disk = preflight_disk(args.bundle, args.manifest_sha256)
            result = {'state': 'read-only-preflight-passed', 'serial': disk['serial'], 'physical_installation': False}
        else: result = install_disk(args.bundle, args.manifest_sha256, args.authorize_erase_serial)
        print(json.dumps(result))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, 'REFUSED/FAILED: '+str(exc)+'\n')


if __name__ == '__main__':
    main()
