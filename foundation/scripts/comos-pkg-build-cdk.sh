#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Build and sign the first functional COMOS-CDK extension package using an
# operator-supplied Ed25519 private key (never embedded in git).
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

if [[ $# -lt 3 || $# -gt 4 ]]; then
    echo "Usage: $0 <version> <signer_id> <priv_key_pem> [out_dir]" >&2
    exit 2
fi

VERSION=$1
SIGNER=$2
PRIV_KEY=$3
OUT_DIR=${4:-$ROOT/build/pkg-repo}
mkdir -p "$OUT_DIR"

STAGE=$(mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT

mkdir -p "$STAGE/src/bin" "$STAGE/src/share/comos-cdk-core"
cat > "$STAGE/src/bin/comos-cdk-ext" <<EOF
#!/usr/bin/env python3
import json, os, shutil
tools = {t: shutil.which(t) for t in ("cc", "gcc", "g++", "rustc", "python3", "git", "make", "cmake", "gdb")}
print(json.dumps({
    "extension": "comos-cdk-core",
    "version": "${VERSION}",
    "pkg_root": os.environ.get("COMOS_PKG_ROOT", "/opt/comos-pkg"),
    "tools": {k: v for k, v in tools.items() if v},
}, indent=2))
EOF
chmod 0755 "$STAGE/src/bin/comos-cdk-ext"
printf 'COMOS Development Kit extension v%s\n' "$VERSION" > "$STAGE/src/share/comos-cdk-core/README"

cat > "$STAGE/manifest.json" <<EOF
{
  "schema": "comos.pkg.manifest.v1",
  "name": "comos-cdk-core",
  "version": "${VERSION}",
  "arch": "noarch",
  "abi": "comos-abi-1",
  "role": "shared",
  "category": "cdk",
  "license": "GPL-3.0-only",
  "signer": "${SIGNER}",
  "exports": [
    "bin/comos-cdk-ext",
    "share/comos-cdk-core/README"
  ]
}
EOF

OUT_TAR="$OUT_DIR/comos-cdk-core-${VERSION}.comos-pkg.tar"
python3 "$ROOT/tools/comos-pkg" pack \
    --manifest "$STAGE/manifest.json" \
    --src "$STAGE/src" \
    --key "$PRIV_KEY" \
    --out "$OUT_TAR"

