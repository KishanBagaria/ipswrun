#!/bin/bash
# Runs one of the examples on macOS under ipswrun with the flags it needs, building it and ipswrun first:
#
#   examples/run.sh <example> [arguments...]
#
# The examples:
#
#   foundation   Foundation: collections, JSON, property lists, dates, regular expressions, files
#   crypto       Security and CommonCrypto: digests, HMAC, AES, key derivation, SecKey
#   swiftrt      the Swift runtime: generics, protocols, reflection, Codable, strings, errors
#   swiftasync   Swift concurrency: async functions, task groups, an actor, sleeping
#   objcinfo     the Objective-C runtime's classes, and those of frameworks given by path
#   guest        a private framework from the shared cache, and a SQLite database in the home
#   shell        system(), popen() and NSTask, with the release's shell and tools
#   service      a Mach service checked in with launchd and used in the same process
#   client       an XPC service and a Mach port of the server example, run beside it
#   prefs        preferences kept by the release's cfprefsd
#   adi          a one-time password asked of the release's adid
#   anisette     anisette, which AuthKit provisions this machine for, over the network
#   findmy       signs in to an Apple ID, and lists its devices and the people sharing their location
#   idslookup    whether phone numbers or emails are on iMessage and FaceTime:
#                examples/run.sh idslookup +15555550123 someone@example.com
#   imessage     registers this machine for iMessage and sends one message typed at the terminal
#                (or "listen": prints the messages that come, and sends each line typed as a reply to the last,
#                for as long as TIMEOUT)
#   icloudmessages  signs this machine in to iCloud, agreeing to its terms, and prints the account's Messages in
#                iCloud: "all", by conversation, "new", what came since the last all or new, or how many raw
#                records of each kind. "trust", which comes first, has one of the account's devices let this
#                machine in to their keys, and "devices" says which can
#   icloudnotes, icloudreminders  print the account's notes, or reminders, in iCloud, on the same machine, signed
#                in to iCloud the same way
#   icloudcontacts  prints the account's contacts, or with "vcard" their vCards, on the same machine
#   icloudcalendar  prints the events of the next 30 days, or of as many as given (-7 is the last week), or with
#                "ics" every event as iCalendar
#   icloudphotos  lists the account's photo library, or with "download" and how many, or none for all, downloads
#                the originals to OUT (~/Downloads/icloudphotos)
#   iclouddrive  lists the files and folders of the account's iCloud Drive, or with "download", and one's path or
#                none for all, downloads them to OUT (~/Downloads/iclouddrive)
#   icloudtabs   prints the tabs open in Safari on the account's devices, and those of its tab groups
#   icloudpasswords  lists the sites and user names, and not the passwords, of the account's iCloud Keychain, once
#                "icloudmessages trust" has let this machine in
#
# The flags are those tests/guests.txt gives the example, and for the examples that use the network,
# which no test runs, those below. RELEASE is the release (27.2.1), and DATA and HOME_DIR the data volume
# and home of those that sign in to an Apple ID and of idslookup ({build} in them becomes the release's).
# A run is stopped after TIMEOUT seconds, ten minutes unless it says otherwise.
#
# anisette and idslookup run from a snapshot of their machine, booted and with its daemons started,
# made by their first run (about a minute) and kept in SNAPSHOTS (~/Library/Caches/ipswrun-snapshots,
# about 1 GB each): a run from it takes seconds. It is made again when the flags, ipswrun, what the
# run loads or the data volume change. Nothing a run from it writes is kept, and making it writes
# nothing to the data volume. SNAPSHOT=1 does the same for any example, SNAPSHOT=0 boots afresh
# without one, and SNAPSHOT=new makes it again.
cd "$(dirname "$0")/.." || exit
name=$1
[ -n "$name" ] && shift
release=${RELEASE:-27.2.1}
bin=examples/bin
build='{build}'
log=${TMPDIR:-/tmp}/ipswrun-$name.log
if [ -z "$name" ] || ! ls examples/"$name".c examples/"$name".m examples/"$name".swift 2>/dev/null | grep -q .; then
	sed -n '2,/^[^#]/{/^#/s/^# \{0,1\}//p;}' examples/run.sh >&2 # the comment above
	exit 2
fi

# AuthKit's daemons and the anisette they make, which every Apple ID sign-in needs.
authkit=(--on-demand 'com.apple.ak.*' --on-demand com.apple.adid --on-demand com.apple.unfreed --on-demand 'com.apple.trustd*')
# The machine the iMessage example registers, which the iCloud ones sign in to iCloud. adid is told it is
# not a virtual one, or it provisions nothing and no Apple ID signs in (examples/ids-hooks.m).
machine=(--device VirtualMac2,1 --network --identity --hook adid=$bin/ids-hooks.dylib
	--data "${DATA:-$HOME/appleid/$build-vma2}" --home "${HOME_DIR:-$HOME/appleid/$build-vma2-home}"
	"${authkit[@]}" --on-demand 'com.apple.accountsd.*' --on-demand 'com.apple.tccd*'
	--on-demand com.apple.SystemConfiguration.configd --on-demand com.apple.securityd.xpc
	--on-demand 'com.apple.ctkd.*' --on-demand 'com.apple.system.opendirectoryd.*')
quiet= # set for an example whose answers are all on standard output: the daemons' output then goes to $log
snapshot= # set for an example that runs from a snapshot unless SNAPSHOT says otherwise
case $name in
anisette)
	flags=(--network "${authkit[@]}")
	snapshot=1 ;;
findmy)
	flags=(--network --data "${DATA:-$HOME/appleid/$build}" --home "${HOME_DIR:-$HOME/appleid/$build-home}"
		"${authkit[@]}" --on-demand 'com.apple.accountsd.*') ;;
idslookup | imessage)
	# With a user at its screen (examples/ids-hooks.m): without one, identityservicesd and apsd send
	# no lookup to Apple.
	flags=("${machine[@]}" --hook identityservicesd=$bin/ids-hooks.dylib --hook apsd=$bin/ids-hooks.dylib
		--on-demand 'com.apple.identityservicesd.*' --on-demand com.apple.apsd)
	# imessage keeps its sign-in and registration on the data volume, so it boots afresh.
	quiet=1
	[ "$name" = idslookup ] && snapshot=1 ;;
icloud*)
	# iCloudHelper sets the account up, and secd, cdpd and TrustedPeersHelper see to its end-to-end
	# encryption keys.
	flags=("${machine[@]}" --hook cdpd=$bin/cdp-hooks.dylib --on-demand 'com.apple.aa.*'
		--on-demand com.apple.iCloudHelper --on-demand 'com.apple.cloudd*' --on-demand 'com.apple.nsurlsessiond*'
		--on-demand 'com.apple.cdp.*' --on-demand 'com.apple.SecureBackupDaemon*'
		--on-demand com.apple.protectedcloudstorage.protectedcloudkeysyncing
		--on-demand com.apple.security.octagon --on-demand com.apple.TrustedPeersHelper
		--on-demand com.apple.securityd.general --on-demand com.apple.corefollowup.agent)
	case "$name $1" in
	"icloudphotos download" | "iclouddrive download")
		out=${OUT:-$HOME/Downloads/$name} folder=/Users/emu/Downloads/icloud
		mkdir -p "$out" || exit
		echo "downloading to $out" >&2
		flags+=(--mount "$folder=$out" --env "DOWNLOADS=$folder") ;;
	esac
	quiet=1 ;;
*)
	how=$(awk -F'\t' -v n="$name" '$1 == n && $2 == "examples" && $3 ~ /macos/ { print $4; exit }' tests/guests.txt)
	if [ "$how" = beside ]; then
		echo "$name is run beside another example, and not by itself" >&2
		exit 2
	fi
	# What is after -- is the guest's own arguments, used when none are given here.
	how=" $how " guest=
	case $how in *" -- "*) guest=${how#* -- } how=${how%% -- *} ;; esac
	eval "flags=($how)"
	[ $# -gt 0 ] || eval "set -- $guest" ;;
esac

# The example, what is run beside it, and ipswrun.
targets=("bin/$name")
for word in "${flags[@]}"; do
	case $word in *"$bin/"*) targets+=("bin/${word##*$bin/}") ;; esac
done
make -s -C examples "${targets[@]}" 2> >(grep -v ": replacing existing signature$" >&2) || exit
go build -o "$bin/ipswrun" ./cmd/ipswrun || exit
codesign --force --sign - --entitlements hypervisor.entitlements "$bin/ipswrun" >/dev/null 2>&1 || exit

# The snapshot: made with the data volume as the base of a layer of the run's own, so that nothing
# is written to it, and run from with neither data volume nor home, which are in the snapshot.
snapshot=${SNAPSHOT:-$snapshot}
case $snapshot in
1 | new)
	save=() keep=() data=()
	for ((i = 0; i < ${#flags[@]}; i++)); do
		case ${flags[i]} in
		--data)
			save+=(--data-base "${flags[i + 1]}") data+=("${flags[i + 1]//\{build\}/*}")
			i=$((i + 1)) ;;
		--home)
			save+=(--home "${flags[i + 1]}")
			i=$((i + 1)) ;;
		*) save+=("${flags[i]}") keep+=("${flags[i]}") ;;
		esac
	done
	# What the snapshot is of: the flags, ipswrun and what the run loads, and when each data volume
	# was last written.
	key=$({
		printf '%s\n' "$release" "${flags[@]}"
		cd examples && shasum bin/ipswrun "${targets[@]:1}"
		for volume in "${data[@]}"; do
			for filled in $volume/filled; do [ -e "$filled" ] && /usr/bin/stat -f '%m %N' "$filled"; done
		done
	} | shasum | cut -c1-12)
	snapshots=${SNAPSHOTS:-$HOME/Library/Caches/ipswrun-snapshots}
	dir=$snapshots/$name-$build-$key
	have=$(ls -d "$snapshots/$name"-*-"$key"/state.gob 2>/dev/null | head -1)
	if [ "$snapshot" = new ] || [ -z "$have" ]; then
		rm -rf "$snapshots/$name"-* # this one's, made again, and those of what is no more
		mkdir -p "$snapshots" || exit
		echo "making a snapshot of $name's machine, once: about a minute" >&2
		"$bin/ipswrun" --timeout "${TIMEOUT:-600}" "${save[@]}" --save-snapshot "$dir" "$release" "$bin/$name" "$@" >/dev/null 2> >(head -c 100000000 >"$log")
		status=$?
		wait
		if [ $status != 0 ]; then
			rm -rf "$snapshots/$name"-*
			tail -20 "$log" >&2
			echo "the snapshot of $name's machine could not be made ($status); the run's output is in $log" >&2
			exit $status
		fi
	fi
	flags=("${keep[@]}" --snapshot "$dir") ;;
esac

# The daemons' output, which is on standard error, is cut at 100 MB.
if [ -z "$quiet" ]; then
	"$bin/ipswrun" --timeout "${TIMEOUT:-600}" "${flags[@]}" "$release" "$bin/$name" "$@" 2> >(head -c 100000000 >&2)
	exit
fi
"$bin/ipswrun" --timeout "${TIMEOUT:-600}" "${flags[@]}" "$release" "$bin/$name" "$@" 2> >(perl -ne '
	BEGIN { ($name, $log) = splice @ARGV, 0, 2; open LOG, ">", $log or die "$log: $!\n" }
	print LOG if ($size += length) <= 100000000;
	print STDERR if /^\Q$name\E: /; # what the example itself says there, as it says it' "$name" "$log")
status=$?
wait
case $status in
0 | 1 | 3) ;;
*)
	tail -20 "$log" >&2
	echo "$name failed ($status); the run's output is in $log" >&2 ;;
esac
exit $status
