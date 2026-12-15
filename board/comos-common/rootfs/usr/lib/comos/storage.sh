#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-only
# Pure POSIX sh helpers for COMOS storage and identity contracts (BusyBox ash safe).

comos_lower() {
    printf '%s' "$1" | tr 'A-F' 'a-f'
}

comos_is_uuid() {
    case "$1" in
        [0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F]-[0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F][0-9a-fA-F])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

comos_is_node_id() {
    case "$1" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f])
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

comos_is_safe_value() {
    _val=$1
    [ -n "$_val" ] || return 1
    [ "${#_val}" -le 128 ] || return 1
    case "$_val" in
        *[!A-Za-z0-9._:/-]* ) return 1 ;;
        * ) return 0 ;;
    esac
}

comos_cmdline_get() {
    _key=$1
    _cmdline_path=${COMOS_PROC_CMDLINE:-/proc/cmdline}
    [ -r "$_cmdline_path" ] || return 1
    _found=1
    _val=""
    # Read tokens whitespace-separated without glob expansion.
    set -f
    for _tok in $(cat "$_cmdline_path"); do
        case "$_tok" in
            "${_key}="*)
                _val=${_tok#"${_key}="}
                _found=0
                ;;
        esac
    done
    set +f
    [ "$_found" -eq 0 ] || return 1
    comos_is_safe_value "$_val" || return 2
    printf '%s\n' "$_val"
    return 0
}

comos_find_partuuid() {
    _target_raw=$1
    comos_is_uuid "$_target_raw" || return 3
    _target=$(comos_lower "$_target_raw")
    _sys_block=${COMOS_SYS_BLOCK:-/sys/class/block}
    _dev_prefix=${COMOS_DEV_PREFIX:-/dev}
    _matches=0
    _matched_dev=""

    [ -d "$_sys_block" ] || return 1
    for _uevent in "$_sys_block"/*/uevent; do
        [ -r "$_uevent" ] || continue
        _devtype=""
        _devname=""
        _partuuid=""
        while IFS='=' read -r _k _v; do
            case "$_k" in
                DEVTYPE) _devtype=$_v ;;
                DEVNAME) _devname=$_v ;;
                PARTUUID) _partuuid=$(comos_lower "$_v") ;;
            esac
        done < "$_uevent"
        if [ "$_devtype" = "partition" ] && [ "$_partuuid" = "$_target" ] && [ -n "$_devname" ]; then
            case "$_devname" in
                */*|*..*) continue ;;
            esac
            _matches=$((_matches + 1))
            _matched_dev="${_dev_prefix}/${_devname}"
        fi
    done

    if [ "$_matches" -eq 1 ]; then
        printf '%s\n' "$_matched_dev"
        return 0
    elif [ "$_matches" -eq 0 ]; then
        return 1
    else
        return 2
    fi
}

comos_root_dev_majmin() {
    _mountinfo=${COMOS_PROC_MOUNTINFO:-/proc/self/mountinfo}
    [ -r "$_mountinfo" ] || return 1
    awk '$5 == "/" { mm = $3 } END { if (mm != "") print mm }' "$_mountinfo"
}

comos_dev_majmin() {
    _dev=$1
    _sys_block=${COMOS_SYS_BLOCK:-/sys/class/block}
    _base=$(basename "$_dev")
    _dev_file="${_sys_block}/${_base}/dev"
    [ -r "$_dev_file" ] || return 1
    cat "$_dev_file"
}

comos_write_state() {
    _dest=$1
    shift
    _dir=$(dirname "$_dest")
    mkdir -p "$_dir"
    chmod 0755 "$_dir"
    _tmp="${_dest}.tmp.$$"
    : > "$_tmp"
    for _line in "$@"; do
        printf '%s\n' "$_line" >> "$_tmp"
    done
    chmod 0644 "$_tmp"
    fsync "$_tmp"
    mv -f "$_tmp" "$_dest"
    fsync "$_dir"
}

comos_read_kv() {
    _file=$1
    _want=$2
    [ -r "$_file" ] || return 1
    while IFS='=' read -r _k _v; do
        if [ "$_k" = "$_want" ]; then
            printf '%s\n' "$_v"
            return 0
        fi
    done < "$_file"
    return 1
}
