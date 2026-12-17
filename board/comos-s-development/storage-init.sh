#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
set -eu
case "${1:-}" in
start)
    for word in $(cat /proc/cmdline); do
        if [ "$word" = comos.mode=recovery ]; then
            mkdir -p /run/comos
            printf 'SCHEMA=comos.storage.state.v1\nSTATE=UNAVAILABLE\nCAUSE=recovery\n' > /run/comos/storage.state
            printf 'SCHEMA=comos.devarea.state.v1\nSTATE=UNAVAILABLE\nCAUSE=recovery\n' > /run/comos/devarea.state
            exit 0
        fi
    done
    /usr/sbin/comos-server storage-check
    /usr/sbin/comos-storage-mount start
    /usr/sbin/comos-node-identity start
    /usr/sbin/comos-server prepare-data
    /usr/sbin/comos-server development-check
    /usr/sbin/comos-devarea-mount start
    ;;
stop)
    /usr/sbin/comos-devarea-mount stop
    /usr/sbin/comos-node-identity stop
    /usr/sbin/comos-storage-mount stop
    ;;
*) exit 2 ;;
esac
