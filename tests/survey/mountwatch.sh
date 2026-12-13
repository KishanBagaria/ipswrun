#!/bin/sh
# Run from the repository root with a macOS or iOS release and device.
# Example: sh tests/survey/mountwatch.sh ./ipswrun 27.2.1 iPhone15,2
set -eu
exe=${1:?ipswrun binary}
release=${2:?release}
device=${3:?device}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
"$exe" --device "$device" --agent local.ipswrun.mountwatch=tests/survey/mountwatch.c \
    --save-snapshot "$root/snapshot" "$release"
"$exe" --device "$device" --snapshot "$root/snapshot" --mount "/Volumes/Probe=$root/mount" \
    "$release" tests/kernel/io/fsfilter.c
# macOS 27.2.1 delivered EV_ADD | EV_CLEAR, VQ_MOUNT and zero data.
grep -Fx 'ident=7 flags=21 fflags=8 data=0' "$root/mount/result"
