#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
exec python3 -B "$BR2_EXTERNAL_ELO_OS_PATH/scripts/comos-s-compose-installation.py" \
    --binaries "$BINARIES_DIR" --host "$HOST_DIR" \
    --inputs "$BR2_EXTERNAL_ELO_OS_PATH/build/comos-s-exp02-inputs"
