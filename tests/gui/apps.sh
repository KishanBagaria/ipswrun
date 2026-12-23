#!/bin/bash
# apps.sh <runner> <cache> <out> [app...]: Apple's apps used at the keyboard and the trackpad of
# a virtual Mac (VirtualMac2,1) on macOS 27.3.1 (26C91), each in a run of its own that logs the
# user in and opens the app from the desktop: Finder, TextEdit, System Settings, Terminal,
# Calculator, Safari, Preview, Mail, Maps, Weather, Messages, Books, Voice Memos, Activity
# Monitor, FaceTime, Phone, Music and TV (all, or those named: finder, textedit, settings,
# terminal, calculator, safari, preview, mail, maps, weather, messages, books, memos, activity,
# facetime, phone, music, tv).
#
#   <runner>  an ipswrun built and signed with hypervisor.entitlements
#   <cache>   the restore image's cache (--cache), e.g. ~/Library/Caches/ipswrun/matrix/26C91
#   <out>     a folder: <out>/base is the data volume desktop.sh makes, made once and kept
#             (remove it for a new one); <out>/<app> has each app's run: its log, its pictures
#             (*.png, taken at each step) and its data volume, a copy of the base (--data-base),
#             which is removed once read unless APPS_KEEP is set
#
# Each run logs in as desktop.sh does, by typing the password once the login window is still,
# begins once the desktop has been still for 45 seconds (as desktop.sh's), and ends after its
# last step. What can be checked without eyes is: that the run went on to its end (the input's),
# the app ran and was quit (it exited with status 0), or, Finder, which is not quit, ran and was
# still running at the end, and none of its processes ended otherwise; and what it was to write
# is on the data volume (TextEdit's document, Terminal's file, Finder's folder); a process that
# ended by a signal is named. The pictures are the rest: look at them. Places on the display are
# fractions of a 1920x1080 one. Seen on 26C91: Calculator does its sum (12+30=42), Finder opens
# a folder and makes and names one, System Settings shows its panes and finds Keyboard's
# settings by a word typed in its search field, Terminal runs a command
# and shows what it says, TextEdit saves what was typed under the name typed in its save panel,
# Preview opens a PDF and finds a word in it, Safari shows http://example.com (whether it
# does is seen in its picture alone), and Messages starts a new message; after
# Calculator is quit another app opens, and Calculator again. Activity Monitor finds a process
# by its name. FaceTime and Phone ask for an Apple Account, and Music and TV welcome their user
# before a window of theirs. The others show their window and
# take a word typed. What System Settings does not do yet is in limits.md (Desktop and apps).
set -uo pipefail

if [ $# -lt 3 ]; then
	echo "usage: $0 <runner> <cache> <out> [finder|textedit|settings|terminal|calculator|safari|preview|mail|maps|weather|messages|books|memos|activity|facetime|phone|music|tv...]" >&2
	exit 2
fi
runner=$1 cache=$2 out=$3 given=$3
shift 3
apps=("$@")
[ ${#apps[@]} -gt 0 ] || apps=(finder textedit settings terminal calculator safari preview mail maps weather messages books memos activity facetime phone music tv)
here=$(cd "$(dirname "$0")" && pwd)
start=31
mkdir -p "$out" || exit
out=$(cd "$out" && pwd) || exit
[ -n "$out" ] && [ "$out" != / ] || { echo "apps.sh: no folder $given" >&2; exit 2; }

# The base: desktop.sh's volume, whose user has logged in once, once desktop.sh has passed.
if [ ! -f "$out/base/passed" ]; then
	rm -rf "$out/base"
	"$here/desktop.sh" "$runner" "$cache" "$out/base" || exit
	touch "$out/base/passed"
fi

services=()
while read -r s; do
	case $s in '' | \#*) continue ;; esac
	services+=(--on-demand "com.apple.$s")
done <"$here/desktop.services"

# The script of what is done, a step a line: "+<seconds> <what>", the seconds after the desktop
# is up, and what as --input has it; "shot <name>" pictures the display then as
# <name>.png. Combinations: "cmd <key>" and "cmdshift <key>" hold command (and shift) for a key.
script() {
	local line at what
	while read -r line; do
		case $line in '' | \#*) continue ;; esac
		at=${line%% *} what=${line#* }
		at=$(awk -v s="$start" -v d="${at#+}" 'BEGIN { printf "%.2f", s + d }')
		case $what in
		shot\ *) echo "$at screenshot $dir/${what#shot }.png" ;;
		cmd\ *) printf '%s key command down\n%s key %s\n%s key command up\n' "$at" "$at" "${what#cmd }" "$(awk -v a="$at" 'BEGIN { printf "%.2f", a + 0.3 }')" ;;
		cmdshift\ *)
			printf '%s key command down\n%s key shift down\n%s key %s\n' "$at" "$at" "$at" "${what#cmdshift }"
			printf '%s key shift up\n%s key command up\n' "$(awk -v a="$at" 'BEGIN { printf "%.2f", a + 0.3 }')" "$(awk -v a="$at" 'BEGIN { printf "%.2f", a + 0.3 }')"
			;;
		*) echo "$at $what" ;;
		esac
	done
}

# open <app>: the app opened from the desktop: Finder's Applications folder (command-shift-A),
# the app's name typed to choose it, and command-O.
open_app() {
	cat <<-EOF
		+0 move 0.4 0.4
		+0.5 click
		+2 cmdshift a
		+8 type $1
		+11 cmd o
	EOF
}

failed=()
fail() {
	echo "apps.sh: $app: $*" >&2
	failed+=("$app")
}

for app in "${apps[@]}"; do
	dir=$out/$app flags=() runs=()
	rm -rf "$dir"
	mkdir -p "$dir/data"
	case $app in
	textedit)
		name=TextEdit then=quit length=90
		steps="$(open_app TextEdit)
+30 shot 1-opened
+31 type Hello from ipswrun
+36 shot 2-typed
+37 cmd s
+45 shot 3-save
+46 type hello
+48 key return
+56 shot 4-saved
+57 cmd q
+70 shot 5-quit"
		;;
	calculator)
		# Then, once it is quit, another app is opened from Finder, and it again.
		name=Calculator then=quit length=150 runs=(Calculator Chess Calculator)
		steps="$(open_app Calculator)
+30 shot 1-opened
+31 type 12+30=
+36 shot 2-sum
+37 cmd q
+50 shot 3-quit
+51 cmdshift a
+57 type Chess
+60 cmd o
+85 shot 4-another
+86 cmd q
+96 cmdshift a
+102 type Calculator
+105 cmd o
+125 shot 5-again
+126 cmd q
+140 shot 6-quit"
		;;
	terminal)
		name=Terminal then=quit length=100
		steps="+0 move 0.4 0.4
+0.5 click
+2 cmdshift u
+8 type Terminal
+11 cmd o
+35 shot 1-opened
+36 type echo made in Terminal > ~/Desktop/terminal.txt; sw_vers
+42 key return
+50 shot 2-ran
+51 type exit
+54 key return
+60 cmd q
+75 shot 3-quit"
		;;
	settings)
		# Panes chosen in the sidebar, then General's About, then a word typed in the sidebar's
		# search field (command-F), whose results are the panes' settings that match it.
		name='System Settings' then=quit length=92
		steps="$(open_app 'System Settings')
+35 shot 1-opened
+36 move 0.352 0.561
+36.5 click
+45 shot 2-appearance
+46 move 0.336 0.622
+46.5 click
+55 shot 3-displays
+56 move 0.340 0.503
+56.5 click
+60 move 0.470 0.425
+60.5 click
+68 shot 4-about
+69 cmd f
+71 type keyboard
+80 shot 5-search
+81 cmd q
+90 shot 6-quit"
		;;
	safari)
		# Opened from its place in the Dock, the second, and given a page of the network to show.
		name=Safari then=quit length=110 flags=(--network)
		steps="+0 move 0.2083 0.958
+0.5 click
+30 shot 1-opened
+31 cmd l
+33 type http://example.com
+36 key return
+70 shot 2-page
+71 cmd q
+90 shot 3-quit"
		;;
	preview)
		# A PDF of the system's, opened by its path in Finder. The search field takes up to 15
		# seconds to open.
		name=Preview then=quit length=99
		steps="+0 move 0.4 0.4
+0.5 click
+2 cmdshift g
+6 type /Library/Documentation/License.lpdf
+9 key return
+14 cmd o
+45 shot 1-opened
+46 cmd f
+62 type warranty
+66 shot 2-found
+67 cmd q
+84 shot 3-quit"
		;;
	mail)
		# No account: Mail asks for one, and shows its window behind.
		name=Mail then=quit length=95
		steps="$(open_app Mail)
+45 shot 1-opened
+46 type someone
+52 shot 2-typed
+53 key escape
+60 cmd q
+80 shot 3-quit"
		;;
	maps | weather | messages | books)
		case $app in
		maps) name=Maps ;;
		weather) name=Weather ;;
		messages) name=Messages ;;
		books) name=Books ;;
		esac
		then=quit length=95
		steps="$(open_app "$name")
+45 shot 1-opened"
		case $app in
		messages) steps+="
+46 cmd n" ;;
		books) steps+="
+46 move 0.589 0.655
+46.5 click
+51 cmd f" ;; # its welcome closed first, by its button
		*) steps+="
+46 cmd f" ;;
		esac
		[ $app != books ] || length=125 # offline, it ends 35 seconds after it is quit: UIKit's limit for the work it has begun
		steps+="
+54 type hello
+60 shot 2-typed
+61 key escape
+63 cmd q
+80 shot 3-quit"
		;;
	facetime | phone)
		# No account: each asks for one, and is given a name but not told to sign in. They need
		# the network: without it FaceTime says only that there is none.
		case $app in
		facetime) name=FaceTime ;;
		phone) name=Phone ;;
		esac
		then=quit length=95 flags=(--network)
		steps="$(open_app "$name")
+50 shot 1-opened
+51 type someone
+56 shot 2-typed
+60 cmd q
+80 shot 3-quit"
		;;
	music | tv)
		# Each welcomes its user, before its window. TV has pages of the network behind it.
		case $app in
		music) name=Music ;;
		tv) name=TV ;;
		esac
		then=quit length=105 flags=(--network)
		steps="$(open_app "$name")
+60 shot 1-opened
+61 cmd q
+85 shot 2-quit"
		;;
	memos)
		name=VoiceMemos then=quit length=85
		steps="$(open_app 'Voice Memos')
+40 shot 1-opened
+41 key return
+50 shot 2-recordings
+51 cmd q
+70 shot 3-quit"
		;;
	activity)
		name='Activity Monitor' then=quit length=85
		steps="+0 move 0.4 0.4
+0.5 click
+2 cmdshift u
+8 type Activity
+11 cmd o
+40 shot 1-opened
+41 move 0.69 0.14
+41.5 click
+43 type Finder
+50 shot 2-found
+51 cmd q
+70 shot 3-quit"
		;;
	finder)
		# Finder stays: it is not quit.
		name=Finder then=stay length=60
		steps="+0 move 0.4 0.4
+0.5 click
+2 cmdshift g
+6 type /Library/Documentation
+8 key return
+15 shot 1-folder
+16 cmdshift o
+22 shot 2-documents
+23 cmdshift n
+28 shot 3-new-folder
+29 type Made in Finder
+31 key return
+38 shot 4-renamed"
		;;
	*)
		echo "apps.sh: no app $app" >&2
		failed+=("$app")
		continue
		;;
	esac
	[ ${#runs[@]} -gt 0 ] || runs=("$name") # the apps that are opened, one as often as it is
	timeout=600 # the login and the waits for stillness, which put off what follows them, besides
	{
		printf '20 still 5\n21 type demo\n22 key return\n30 still 45\n'
		script <<<"$steps
+$length end"
	} >"$dir/input"
	echo "apps.sh: $app" >&2
	# A run bounded in time (killed 300 seconds past its timeout) and in output: what it says is
	# one JSON document (--json), which is cut at 200 MB and is then no document, and what is
	# said beside it (the run killed, ipswrun not run) is kept in <app>/stderr.
	{ perl -e '
		my $limit = shift;
		my $pid = fork // die "apps.sh: fork: $!\n";
		$pid or exec(@ARGV) or do { print STDERR "apps.sh: cannot run $ARGV[0]: $!\n"; exit 127 };
		$SIG{ALRM} = sub { kill "KILL", $pid; waitpid($pid, 0); print STDERR "apps.sh: killed\n"; exit 137 };
		alarm $limit;
		waitpid($pid, 0);
		exit($? & 127 ? 128 + ($? & 127) : $? >> 8);
	' "$((${timeout%.*} + 300))" "$runner" --device VirtualMac2,1 --identity --restore-disk --root --missing \
		--backend hypervisor --cpus 1 --data-base "$out/base/volume" --data "$dir/data" --cache "$cache" \
		--timeout "$timeout" "${services[@]}" --on-demand com.apple.Virtualization.AppleVirtualPlatformHIDBridge \
		--input "$dir/input" --screenshot "$dir/end.png" ${flags[@]+"${flags[@]}"} --json 27.3.1 system:/bin/sleep 3000 </dev/null \
		| head -c 200000000 >"$dir/run.json"; } 2>&1 | tail -c 5000000 >"$dir/stderr"
	# What ipswrun said, as it would without --json, after what was said beside it.
	log=$dir/log
	{
		cat "$dir/stderr"
		python3 -I -c 'import json, sys; sys.stdout.write(json.load(open(sys.argv[1])).get("stderr", ""))' "$dir/run.json" ||
			echo "apps.sh: $dir/run.json is no JSON document"
	} 2>&1 | tail -c 5000000 >"$log"
	volume=$dir/data/volume
	grep -a -q -E '"stop_trigger": "input: end at' "$dir/run.json" || fail "the run did not go on to its end (see $log)"
	# The run's processes (--json): an app has one for each time it was opened, which is to have
	# ended with status 0, quit, or, of one that stays, to be running still. Each process that
	# ended by a signal is named.
	python3 -I - "$dir/run.json" "$then" "${runs[@]}" <<-'EOF' || fail "${runs[*]} did not run and $then (see $log)"
		import collections, json, sys
		try:
		    run = json.load(open(sys.argv[1]))
		except ValueError:
		    print(f"apps.sh: {sys.argv[1]} is no JSON document", file=sys.stderr)
		    sys.exit(1)
		stays, wanted = sys.argv[2] == "stay", collections.Counter(sys.argv[3:])
		ran, right = collections.Counter(), collections.Counter()
		for p in run.get("processes", []):
		    if p.get("signal"):
		        print(f"apps.sh: {p['label']} (pid {p['pid']}) ended by signal {p['signal']}", file=sys.stderr)
		    for app in wanted:
		        if p.get("path", "").endswith(f"/{app}.app/Contents/MacOS/{app}"):
		            ran[app] += 1
		            if not p["exited"] if stays else p["exited"] and p["exit_code"] == 0 and not p.get("signal"):
		                right[app] += 1
		sys.exit(0 if ran == wanted == right else 1)
	EOF
	case $app in
	textedit)
		# Saved under the name typed into the save panel (hello), which the panel's service takes.
		found=$(grep -l -r 'Hello from ipswrun' "$volume/Users/demo" 2>/dev/null | head -1)
		if [ -z "$found" ]; then
			fail "no document with what was typed"
		elif [ "${found##*/}" != hello.rtf ]; then
			fail "the document was saved as ${found#"$volume"}, not under the name typed (hello.rtf)"
		else
			echo "apps.sh: textedit: saved ${found#"$volume"}" >&2
		fi
		;;
	terminal)
		[ "$(cat "$volume/Users/demo/Desktop/terminal.txt" 2>/dev/null)" = "made in Terminal" ] || fail "no ~/Desktop/terminal.txt"
		;;
	finder)
		[ -d "$volume/Users/demo/Documents/Made in Finder" ] || fail "no folder ~/Documents/Made in Finder"
		;;
	settings)
		# What the search finds is what systemsettingsagent has given corespotlightd of the
		# panes' App Intents extensions, which runningboardd starts for it, Keyboard's among them
		# (corespotlightd writes its index out later, so the index is not what is looked at).
		grep -a -q -E '"path": "[^"]*/KeyboardSettingsIntents"' "$dir/run.json" ||
			fail "Keyboard's App Intents extension did not run for systemsettingsagent"
		;;
	esac
	ls "$dir"/*.png >/dev/null 2>&1 || fail "no pictures"
	[ -n "${APPS_KEEP:-}" ] || rm -rf "$dir/data"
done
if [ ${#failed[@]} -gt 0 ]; then
	echo "apps.sh: failed: ${failed[*]}; the pictures are in $out/<app>" >&2
	exit 1
fi
echo "apps.sh: ${apps[*]}: what can be checked without eyes is so; the pictures are in $out/<app>" >&2
