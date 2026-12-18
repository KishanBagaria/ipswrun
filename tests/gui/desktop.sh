#!/bin/bash
# desktop.sh <runner> <cache> <out>: from nothing, a virtual Mac (VirtualMac2,1) on macOS 27.2.1
# (26B131) with a user who logs in at its login window, typing their password there, and a
# screenshot of the desktop they get (wallpaper, menu bar, Dock) in <out>/desktop.png, taken once
# the desktop has been still for 45 seconds. It fails if the menu bar is not drawn on both sides
# (the front app's menus on the left, the clock and the other status items on the right) or a
# process of the desktop is not running at the end or ended while the guest ran.
#
#   <runner>  an ipswrun built and signed with hypervisor.entitlements
#   <cache>   the restore image's cache (--cache), e.g. ~/Library/Caches/ipswrun/matrix/26B131
#   <out>     a folder for the data volume (<out>/volume, made anew), each step's log and the picture
#
# Each step is one run on the same data volume, with the restore image's system disk, Preboot and
# Data volumes under Apple's APFS driver (--restore-disk --identity). The user is demo, password
# demo, a throwaway account inside the emulated machine. A step that fails stops the script and
# names itself and its log. The whole takes about 7 minutes, most of it the boot, which ends when
# the desktop is pictured, at most 600 seconds of the machine's time. Needs an Apple silicon Mac
# (the paravirtual GPU) and Go (tests/gui/menubar). DESKTOP_CPUS is the machine's processors
# (--cpus), one if it is not set.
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
			--root --missing --backend hypervisor --cpus "${DESKTOP_CPUS:-1}" --data "$volume" --cache "$cache" --timeout "$timeout" \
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

# guest <timeout> [flags...] <guest...>: a run that ends with the guest's exit, not a stop or a
# signal; its status is the guest's.
guest() {
	local status=0
	run "$@" || status=$?
	[ $status != 70 ] || fail "ipswrun stopped: $(stopped) (see $out/$step.log)"
	[ $status -lt 128 ] || fail "ended by signal $((status - 128)) (see $out/$step.log)"
	return $status
}

# must <timeout> [flags...] <guest...>: a run whose guest exits 0.
must() {
	local status=0
	guest "$@" || status=$?
	[ $status = 0 ] || fail "the guest exited $status (see $out/$step.log)"
}

# boot <timeout> [flags...] <guest...>: a run that goes on until its input ends it.
boot() {
	run "$@" || true
	case $(stopped) in
	*"stopped on trigger input: end"*) ;;
	*) fail "the run did not go on until its input ended it: $(stopped) (see $out/$step.log)" ;;
	esac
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

step=add-user # Apple's sysadminctl makes the user's record in the local directory, with their password.
must 300 "${admin[@]}" $release system:/usr/sbin/sysadminctl -addUser $user -fullName "Demo User" \
	-password $password -home /Users/$user
[ -f "$users/$user.plist" ] || fail "no record $users/$user.plist"

step=setup-done # Setup Assistant is not to run: the machine has been set up.
must 100 $release system:/usr/bin/touch /var/db/.AppleSetupDone

step=user-home
# A new user's first login on a Mac runs Setup Assistant's panes for them (MiniBuddy) before the
# desktop: the login's account updater runs its MiniLauncher plugin, which, for an account that
# has not logged in before, sets MiniBuddyLaunch in the user's com.apple.loginwindow, and
# loginwindow waits for the panes. The plugin skips them when the user's home has a .skipbuddy
# file, which Setup Assistant itself writes (mbbackgrounduseragent, as the user) for an account it
# sets up to skip them. So the home is made as an administrator makes it, by Apple's createhomedir
# from the user template, and the file put in it, the user's own. Once the updater has run,
# loginwindow notes the release in the user's loginwindow domain and does not run it again for
# that release, so a later login on the volume (apps.sh's) goes to the desktop too.
must 300 "${admin[@]}" $release system:/bin/sh -c "/usr/sbin/createhomedir -c -u $user &&
	/usr/bin/install -o $user -g staff -m 0644 /dev/null /Users/$user/.skipbuddy"

step=check-password # Apple's dscl takes the password.
must 200 "${admin[@]}" $release system:/usr/bin/dscl . -authonly $user $password

# The login, the machine's first boot: the user logs in at loginwindow, and their session draws
# the desktop. The run ends when its input does, while the guest (a long sleep) still runs, and
# the display is pictured then.
step=login
# The password is typed once the login window is up: once the display has been still for five
# seconds (but for the password field's caret), whenever that is. The desktop is ready once the
# display has been still again, for 45 seconds, after the login: longer than the login window is still while the user's session starts (20 seconds was not), shorter than the clock's minute.
printf '20 still 5\n21 type %s\n22 key return\n30 still 45\n31 end\n' $password >"$out/login.input"
boot 600 "${services[@]}" --on-demand com.apple.Virtualization.AppleVirtualPlatformHIDBridge \
	--input "$out/login.input" --screenshot "$out/desktop.png" $release system:/bin/sleep 900
[ -s "$out/desktop.png" ] || fail "no picture (see $out/$step.log)"
# ipswrun names the processes running at the end, and each that ended while the guest ran: the
# desktop's are to be among the first and none of them among the second. A program launchd
# started for a service it was asked for comes and goes as it will, and ipswrun says nothing of
# its end; but it names a second process of a program by the program's name and its pid (Dock,
# then Dock.4321), so the processes of each program it names are those it started. Each of the
# desktop's is to have been started once.
for p in WindowServer loginwindow Dock Finder SystemUIServer WallpaperAgent ControlCenter MenuBarAgent; do
	grep -a -q -E "^  running: $p(\.[0-9]+)? \(pid" "$out/$step.log" || fail "$p was not running at the end (see $out/$step.log)"
	ended=$(grep -a -m1 -E "^ipswrun: $p(\.[0-9]+)? (\(pid [0-9]+\) ended by signal|exited with status)" "$out/$step.log") || true
	[ -z "$ended" ] || fail "${ended#ipswrun: } (see $out/$step.log)"
	again=$(grep -a -o -E "^  running: $p\.[0-9]+ \(pid" "$out/$step.log" | sed -E 's/^  running: (.*) \(pid$/\1/' | paste -s -d ' ' -) || true
	[ -z "$again" ] || fail "$p was started more than once: $again is running, a process of $p started after the first (see $out/$step.log)"
done
# The menu bar is drawn: its menus and its status items (a picture with the wallpaper and the
# Dock and an empty bar has been seen with all of the processes above running).
bar=$(cd "$here/../.." && go run ./tests/gui/menubar "$out/desktop.png") || fail "$bar (see $out/desktop.png)"
when=$(stopped)
echo "desktop.sh: the desktop is in $out/desktop.png, pictured at ${when##*end at }" >&2
