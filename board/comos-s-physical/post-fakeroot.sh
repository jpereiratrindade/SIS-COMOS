#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
# EXP02 binds the console credential to its sealed private input; an omitted
# environment variable must not silently produce a locked recovery console.
if [ -n "${BR2_CONFIG:-}" ] && grep -qx 'BR2_PACKAGE_COMOS_DEVELOPMENT=y' "$BR2_CONFIG"; then
    exec python3 -B "$BR2_EXTERNAL_ELO_OS_PATH/scripts/comos-s-console-credential.py" \
        "$1" "$BR2_EXTERNAL_ELO_OS_PATH/build/comos-s-exp02-inputs/operator.sha512crypt"
fi
# No credential is inferred or generated here. Default image stays locked.
[ -n "${COMOS_S_LOCAL_OPERATOR_HASH_FILE:-}" ] || exit 0
exec python3 -B "$BR2_EXTERNAL_ELO_OS_PATH/scripts/comos-s-console-credential.py" "$1" "$COMOS_S_LOCAL_OPERATOR_HASH_FILE"
