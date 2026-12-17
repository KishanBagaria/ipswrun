#!/bin/bash
# desktop.sh <runner> <cache> <out>: from nothing, a virtual Mac (VirtualMac2,1) on macOS 27.2.1
# (26B131) with a user who logs in by themselves, and a screenshot of the desktop they get
# (wallpaper, menu bar, Dock) in <out>/desktop.png.
#
#   <runner>  an ipswrun built and signed with hypervisor.entitlements
#   <cache>   the restore image's cache (--cache), e.g. ~/Library/Caches/ipswrun/matrix/26B131
#   <out>     a folder for the data volume (<out>/volume, made anew), each step's log and the picture
#
# Each step is one run on the same data volume, with the restore image's system disk, Preboot and
# Data volumes under Apple's APFS driver (--restore-disk --identity). The user is demo, password
# demo, a throwaway account inside the emulated machine. A step that fails stops the script and
# names itself and its log. Two steps are not Apple's own tools (limits.md, Login): the user's
# password hash is written into their record from the host, and /etc/kcpassword by kcpassword.c.
# And the machine boots twice, as the first boot's login does not draw. The whole takes about 10
# minutes, most of it the two boots; the second runs for 300 seconds of the machine's time and is
# pictured then. Needs an Apple silicon Mac (the paravirtual GPU).
set -euo pipefail

if [ $# -ne 3 ]; then
	echo "usage: $0 <runner> <cache> <out>" >&2
	exit 2
fi
runner=$1 cache=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
release=27.2.1
user=demo password=demo

mkdir -p "$out"
out=$(cd "$out" && pwd)
volume=$out/volume
rm -rf "$volume"
mkdir "$volume"
rm -f "$out"/*.log "$out"/*.status "$out/desktop.png"

fail() {
	echo "desktop.sh: step $step failed: $*" >&2
	exit 1
}

# run <timeout> [flags...] <guest...>: one bounded run on the volume, logged to <out>/<step>.log,
# its time and output capped (the log keeps the end, where ipswrun says why it stopped); its status
# is ipswrun's: the guest's exit status, or 70 when the run stopped (on a call ipswrun does not
# implement, or at its timeout), which names itself last. A run still going 300 seconds past its
# timeout is killed and the step fails: Go ignores SIGALRM, so an alarm on
# ipswrun itself would never end it.
run() {
	local timeout=$1
	shift
	echo "desktop.sh: $step" >&2
	{
		perl -e '
			my $limit = shift;
			my $pid = fork // die "desktop.sh: fork: $!\n";
			$pid or exec(@ARGV) or do { print STDERR "desktop.sh: cannot run $ARGV[0]: $!\n"; exit 127 };
			$SIG{ALRM} = sub {
				kill "KILL", $pid;
				waitpid($pid, 0);
				print STDERR "desktop.sh: ipswrun was still running $limit seconds on and was killed\n";
				exit 137;
			};
			alarm $limit;
			waitpid($pid, 0);
			exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
		' "$((timeout + 300))" "$runner" --device VirtualMac2,1 --identity --restore-disk \
			--root --missing --backend hypervisor --cpus 1 --data "$volume" --cache "$cache" --timeout "$timeout" \
			"$@" </dev/null 2>&1 && echo 0 >"$out/$step.status" || echo $? >"$out/$step.status"
	} | tail -c 5000000 >"$out/$step.log"
	local said
	said=$(grep -a '^desktop.sh: ' "$out/$step.log" | tail -1) || true
	[ -z "$said" ] || fail "${said#desktop.sh: } (see $out/$step.log)"
	return "$(cat "$out/$step.status")"
}

# stopped: why the step's run stopped, ipswrun's last word.
stopped() {
	grep -a -E '^ipswrun: ' "$out/$step.log" | grep -a -v -E 'not implemented, and answered|refused launchd|exited with status|ended by signal|every call made|--screenshot:' | tail -1
}

# ok <status>: the step's run ended with the guest's exit, not a stop or a signal.
ok() {
	[ "$1" != 70 ] || fail "ipswrun stopped: $(stopped) (see $out/$step.log)"
	[ "$1" -lt 128 ] || fail "ended by signal $(($1 - 128)) (see $out/$step.log)"
}

# The services the login and the desktop need, a --on-demand for each.
services=()
while read -r s; do
	case $s in '' | \#*) continue ;; esac
	services+=(--on-demand "com.apple.$s")
done <"$here/desktop.services"
# What making a user and setting its login asks: Open Directory, the rights and the keychain.
admin=()
for s in 'system.opendirectoryd.*' authd trustd securityd SecurityServer CodeSigningHelper systemadministration.writeconfig; do
	admin+=(--on-demand "com.apple.$s")
done
users=$volume/volume/private/var/db/dslocal/nodes/Default/users

step=add-user # Apple's sysadminctl makes the user's record in the local directory.
status=0
run 300 "${admin[@]}" $release system:/usr/sbin/sysadminctl -addUser $user -fullName "Demo User" \
	-password $password -home /Users/$user || status=$?
ok $status
[ -f "$users/$user.plist" ] || fail "no record $users/$user.plist"

step=setup-done # Setup Assistant is not to run: the machine has been set up.
status=0
run 100 $release system:/usr/bin/touch /var/db/.AppleSetupDone || status=$?
ok $status
[ $status = 0 ] || fail "touch exited $status (see $out/$step.log)"

# sysadminctl writes no password hash here: Open Directory's change of password stops at the
# first unlock record, which Apple's APFS driver refuses on the restore disk's Data volume
# (limits.md, Login). So the host writes the hash, as opendirectoryd would have: a
# SALTED-SHA512-PBKDF2 ShadowHashData into the record.
step=password
python3 -I - "$users/$user.plist" "$password" <<'E' || fail "the hash was not written"
import hashlib, os, plistlib, sys
path, password = sys.argv[1], sys.argv[2].encode()
raw = open(path, 'rb').read()
record = plistlib.loads(raw)
salt, iterations = os.urandom(32), 45000
entropy = hashlib.pbkdf2_hmac('sha512', password, salt, iterations, 128)
shadow = {'SALTED-SHA512-PBKDF2': {'entropy': entropy, 'salt': salt, 'iterations': iterations}}
record['ShadowHashData'] = [plistlib.dumps(shadow, fmt=plistlib.FMT_BINARY)]
record['authentication_authority'] = [';ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>']
fmt = plistlib.FMT_BINARY if raw.startswith(b'bplist') else plistlib.FMT_XML
open(path, 'wb').write(plistlib.dumps(record, fmt=fmt))
E

step=check-password # Apple's dscl takes the password.
status=0
run 200 "${admin[@]}" $release system:/usr/bin/dscl . -authonly $user $password || status=$?
ok $status
[ $status = 0 ] || fail "dscl -authonly exited $status (see $out/$step.log)"

# Apple's sysadminctl sets the user to log in by themselves; it cannot write /etc/kcpassword here
# (limits.md, Login), and kcpassword.c does, in the machine, as root.
step=autologin
status=0
run 200 "${admin[@]}" $release system:/usr/sbin/sysadminctl -autologin set -userName $user -password $password || status=$?
ok $status
[ "$(plutil -extract autoLoginUser raw "$volume/volume/Library/Preferences/com.apple.loginwindow.plist" 2>/dev/null)" = $user ] ||
	fail "loginwindow's autoLoginUser is not $user (see $out/$step.log)"
step=kcpassword
status=0
run 100 $release "$here/kcpassword.c" $password || status=$?
ok $status
[ $status = 0 ] || fail "kcpassword.c exited $status (see $out/$step.log)"
[ -s "$volume/volume/private/etc/kcpassword" ] || fail "no /etc/kcpassword"

# The first boot: its login does not draw. The system tccd, started for the first time, makes its
# registry (REG.db) and then waits on itself (limits.md, Login). It is let run for two minutes,
# and the next boot finds the registry made and logs in.
step=first-boot
status=0
run 120 "${services[@]}" $release system:/bin/sleep 900 || status=$?
case $(stopped) in
"ipswrun: timed out"*) ;;
*) fail "the first boot did not run to its timeout: $(stopped) (see $out/$step.log)" ;;
esac
[ -f "$volume/volume/Library/Application Support/com.apple.TCC/REG.db" ] || fail "tccd made no REG.db (see $out/$step.log)"

# The login: loginwindow logs the user in, and the user's session draws the desktop. The run ends
# at its timeout, while the guest (a long sleep) still runs, and the display is pictured then.
step=login
status=0
run 300 "${services[@]}" --screenshot "$out/desktop.png" $release system:/bin/sleep 900 || status=$?
case $(stopped) in
"ipswrun: timed out"*) ;;
*) fail "the login did not run to its timeout: $(stopped) (see $out/$step.log)" ;;
esac
[ -s "$out/desktop.png" ] || fail "no picture (see $out/$step.log)"
# At the timeout ipswrun lists each process and its threads: the desktop's are among them.
for p in WindowServer loginwindow Dock Finder SystemUIServer WallpaperAgent; do
	grep -a -q -E "^  (threads of|in) $p (\(pid|\.[0-9]+ \(pid)" "$out/$step.log" || fail "$p was not running at the end (see $out/$step.log)"
done
echo "desktop.sh: the desktop is in $out/desktop.png" >&2
