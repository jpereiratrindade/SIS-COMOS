# SPDX-License-Identifier: GPL-3.0-only
"""Shared host provenance. Hashes establish integrity, not authenticity or boot success."""
from pathlib import Path
import build_state as state


def describe(root, foundation, profile, patterns, effective_configs=(), artifacts=None):
    root, foundation = Path(root), Path(foundation)
    own, common = state.revision(root), state.revision(foundation)
    inputs = state.inventory(root, patterns)
    return {
        'schema': 'comos.provenance.v1', 'profile': profile,
        'workstation_commit': own['commit'], 'workstation_dirty': own['dirty'],
        'foundation_commit': common['commit'], 'foundation_dirty': common['dirty'],
        'source_inputs': inputs,
        'effective_configs': {str(Path(p)): state.sha(p) for p in effective_configs},
        'artifacts': artifacts or {},
        'validation': 'content-record-only; no runtime, authenticity or reproducibility acceptance implied',
    }
