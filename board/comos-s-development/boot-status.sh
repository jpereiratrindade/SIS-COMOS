#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
case "${1:-}" in
start)
    printf '\nCOMOS_BOOT_STATUS_BEGIN\n'
    /usr/bin/comos-status
    printf 'COMOS_BOOT_STATUS_END\n'
    ;;
stop) exit 0 ;;
*) exit 2 ;;
esac
