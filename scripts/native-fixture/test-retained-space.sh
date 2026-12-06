#!/bin/sh
set -eu

fixture="$(cd -- "$(dirname -- "$0")" && pwd)"
work="$(mktemp -d)"
retained="$work/retained"
checkpoint="$work/checkpoint"
export TEST_CHECKPOINT="$checkpoint"
mkdir "$retained" "$checkpoint"
trap 'rm -f -- "$work/df" "$work/stat" "$work/result"; rmdir -- "$retained" "$checkpoint" "$work"' EXIT

cat >"$work/df" <<'EOF'
#!/bin/sh
printf 'Filesystem Blocks Used Available Capacity Mounted\n'
printf 'test %s 1 %s 1%% /retained\n' "$TEST_CAPACITY" "$TEST_AVAILABLE"
EOF
cat >"$work/stat" <<'EOF'
#!/bin/sh
if test "$1" = -f; then
    printf '%s\n' "$TEST_FILESYSTEM"
elif test "$4" = "$TEST_CHECKPOINT"; then
    printf '%s\n' "$TEST_CHECKPOINT_DEVICE"
else
    printf '%s\n' "$TEST_DEVICE"
fi
EOF
chmod +x "$work/df" "$work/stat"

check() {
    actual=0
    (
        export TEST_FILESYSTEM=ext2/ext3 TEST_DEVICE=100 TEST_CHECKPOINT_DEVICE="$6"
        export TEST_CAPACITY="$4" TEST_AVAILABLE="$5" PATH="$work:$PATH"
        export PLUTO_GO_CI_DISK_PROFILE="$2" PLUTO_GO_CI_DISK_DEVICE="$3"
        /bin/sh "$fixture/retained-space.sh" "$retained" NATIVE_C01 "$checkpoint"
    ) >"$work/result" 2>&1 || actual=$?
    if test "$actual" -ne "$1"; then
        cat "$work/result" >&2
        printf 'Expected retained-space exit %s, got %s\n' "$1" "$actual" >&2
        exit 1
    fi
}

check 75 '' '' 10737418240 5368709120 100
check 0 '' '' 91268055040 69793218560 100
check 0 compact-10gib 100 10737418240 5368709120 100
grep -Fxq NATIVE_C01_DISK_FREE_BYTES=5368709120 "$work/result"
check 75 compact-10gib 100 10737418241 5368709120 100
check 75 compact-10gib 100 10737418240 536870911 100
check 75 compact-10gib 101 10737418240 5368709120 100
check 75 compact-10gib 100 10737418240 5368709120 101
check 75 compact-10gib '' 10737418240 5368709120 100
check 75 unexpected 100 10737418240 5368709120 100
printf 'Retained filesystem compatibility, capacity, device and headroom checks passed.\n'
