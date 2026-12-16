# SPDX-License-Identifier: GPL-3.0-only
"""Public part API. v1 remains a frozen compatibility adapter; v2 is generic."""
import argparse
import json
import sys
import parts_legacy_v1


def cli():
    # Existing consumers import this entry point and keep their v1 CLI verbatim.
    args = sys.argv[1:]
    try:
        parser = argparse.ArgumentParser(add_help=False)
        parser.add_argument('--spec')
        parsed, _ = parser.parse_known_args(args)
        with open(parsed.spec) as stream:
            schema = json.load(stream).get('schema')
    except (ValueError, TypeError, OSError, json.JSONDecodeError):
        schema = None
    if schema == 'comos.parts.v2':
        from part_contracts import cli as generic_cli
        generic_cli()
    else:
        parts_legacy_v1.legacy_cli()


# Preserve the v1 Python API as well as its CLI, including monkeypatch semantics
# used by existing regression tests. cli is installed on the original module.
if __name__ != '__main__':
    sys.modules[__name__] = parts_legacy_v1
    # Save original cli before installing the dispatcher to avoid recursion.
    if not hasattr(parts_legacy_v1, 'legacy_cli'):
        parts_legacy_v1.legacy_cli = parts_legacy_v1.cli
    parts_legacy_v1.cli = cli
