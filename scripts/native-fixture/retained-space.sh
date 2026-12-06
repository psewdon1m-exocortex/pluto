#!/bin/sh
set -eu

root="${1:?retained directory required}"
evidence_prefix="${2:-}"
profile="${PLUTO_GO_CI_DISK_PROFILE:-standard}"
shift 2

observe() {
    test -d "$1" && test ! -L "$1" || exit 75
    filesystem="$(stat -f -c %T -- "$1")"
    case "$filesystem" in tmpfs|ramfs) exit 75 ;; esac
    blocks="$(df -PB1 -- "$1" | awk 'NR == 2 { print $2, $4 }')"
    IFS=' ' read -r capacity available extra <<EOF
$blocks
EOF
    test -z "$extra" || exit 75
    case "$capacity" in ""|*[!0-9]*) exit 75 ;; esac
    case "$available" in ""|*[!0-9]*) exit 75 ;; esac
}

require_compact() {
    case "$filesystem" in ext2/ext3|xfs) ;; *) exit 75 ;; esac
    device="${PLUTO_GO_CI_DISK_DEVICE:-}"
    case "$device" in ""|*[!0-9]*) exit 75 ;; esac
    test "$device" -gt 0 && test "$(stat -c %d -- "$1")" = "$device" || exit 75
    test "$capacity" -gt 0 && test "$capacity" -le 10737418240 || exit 75
    test "$available" -ge 536870912 || exit 75
}

observe "$root"
if test -n "$evidence_prefix"; then
    printf '%s_DISK_FILESYSTEM=%s\n%s_DISK_FREE_BYTES=%s\n' \
        "$evidence_prefix" "$filesystem" "$evidence_prefix" "$available"
fi

case "$profile" in
    standard)
        test "$available" -ge 69793218560 || exit 75
        ;;
    compact-10gib)
        require_compact "$root"
        for companion in "$@"; do
            observe "$companion"
            require_compact "$companion"
        done
        ;;
    *) exit 75 ;;
esac
