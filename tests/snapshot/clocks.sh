#!/bin/bash
# clocks.sh <runner> <cache> <out>: a virtual Mac (VirtualMac2,1) on macOS 27.2.1 (26B131) saved as
# a snapshot with its kernel extensions, and restored to start the drivers of its two clocks of the
# day (ApplePL031RTC, AppleVirtualPlatformRTC), which read their registers where the restored
# device tree puts them. A device the restored kernel is not given stops the run.
#
#   <runner>  an ipswrun built and signed with hypervisor.entitlements
#   <cache>   the restore image's cache (--cache), e.g. ~/Library/Caches/ipswrun/matrix/26B131
#   <out>     a folder for the snapshot, the guest and each run's log (made anew)
#
# Takes about a minute. Needs an Apple silicon Mac.
set -euo pipefail

if [ $# -ne 3 ]; then
	echo "usage: $0 <runner> <cache> <out>" >&2
	exit 2
fi
runner=$1 cache=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
rm -rf "$out"
mkdir -p "$out"
out=$(cd "$out" && pwd)

clang -arch arm64 -mmacosx-version-min=12.0 -framework IOKit -o "$out/clocks" "$here/clocks.c"
codesign --force --sign - "$out/clocks" 2>/dev/null

# run <log> <flags...>: one run, ended if it is still going 300 seconds on, its output capped.
run() {
	local log=$1
	shift
	perl -e 'alarm 300; exec @ARGV or exit 127' "$runner" --device VirtualMac2,1 --identity \
		--backend hypervisor --cache "$cache" --timeout 120 "$@" </dev/null 2>&1 | tail -c 1000000 >"$out/$log"
}

run save.log --warm-kext iosurface --save-snapshot "$out/snapshot" 27.2.1 ||
	{ echo "clocks.sh: saving the snapshot failed (see $out/save.log)" >&2; exit 1; }
run restore.log --snapshot "$out/snapshot" 27.2.1 "$out/clocks" ||
	{ echo "clocks.sh: the restored run failed (see $out/restore.log)" >&2; exit 1; }
for clock in ApplePL031RTC AppleVirtualPlatformRTC '2 clocks'; do
	grep -a -q -x "$clock" "$out/restore.log" || { echo "clocks.sh: no \"$clock\" (see $out/restore.log)" >&2; exit 1; }
done
rm -rf "$out/snapshot"
echo "clocks.sh: the restored kernel's clock drivers started" >&2
