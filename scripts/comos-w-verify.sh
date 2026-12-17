#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Verify COMOS-W graphical layer unit contracts and OVMF QEMU readiness.
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

python3 -B tests/comos/comos-w-readiness-test.py
exec python3 -B tests/comos/comos-w-qemu-readiness.py "$@"
