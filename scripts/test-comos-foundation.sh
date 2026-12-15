#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
python3 -B tests/comos/foundation-storage-test.py
python3 -B tests/comos/pkg-source-test.py
python3 -B foundation/tools/comos-pkg --help >/dev/null
python3 -B foundation/tools/comos-cdk --help >/dev/null
mkdir -p build
for tool in comos-observe comos-contract-check comos-dev-policy comos-pkg-verify; do
    rustc --edition=2021 -D warnings --test "foundation/tools/$tool.rs" -o "build/$tool-tests"
    "build/$tool-tests"
    rustc --edition=2021 -D warnings -O "foundation/tools/$tool.rs" -o "build/$tool"
done
