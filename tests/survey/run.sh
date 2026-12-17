#!/bin/bash
# Reproducible `--missing` survey runner for ipswrun: uncovers missing syscalls, Mach traps, MIG
# routines, and driver gaps across Apple frameworks, LaunchDaemons, and system binaries.
#
#   tests/survey/run.sh <frameworks|daemons|binaries> [options] <release>
#
#   frameworks   Run tests/survey/frameworks.m under `--missing` (and optionally compare with
#                this Mac via --native).
#   daemons      Enumerate /System/Library/LaunchDaemons/*.plist in the release, probe each job
#                under `--missing --root` by messaging a Mach service with `--on-demand` or
#                running its ProgramArguments if there are no services. Rank missing calls
#                by survey runs. A queued message does not establish provider startup.
#   binaries     Run every Mach-O in /bin, /sbin, /usr/bin, /usr/sbin, /usr/libexec with no
#                arguments in a fresh writable directory under `--missing` and rank missing calls.
#                Each is started by the release's perl, as tests/survey/native.pl starts it on a
#                Mac, so that its parent is no more launchd than there. Compare with a macOS VM
#                using native.pl and tests/survey/score.py, with --network as the VM has one.
#
# Options:
#   --device=PROD   Target device (default: Macmini9,1)
#   --identity      Give the machine an identity and its device's kernel extensions
#                   (VirtualMac2,1 is then as the VM of native.pl)
#   --network       Let the guests reach the network beyond the machine (ipswrun --network)
#   --backend=NAME  CPU backend: auto, hypervisor, kvm, or unicorn
#   --runner=PATH   Reuse a prebuilt ipswrun (already signed on macOS), relative to repo root or absolute
#   --offline       Use only pages already in IPSWRUN_CACHE (defaults to the matrix cache)
#   --jobs=N        Parallel workers for daemons/binaries (default: CPU count)
#   --timeout=S     Per-target timeout in seconds (default: 15 for daemons/binaries, 60 for frameworks)
#   --limit=N       Cap number of daemons/binaries surveyed (0 = all; useful for quick checks)
#   --native        (frameworks only) also build and run natively on this Mac for side-by-side output
set -euo pipefail
cd "$(dirname "$0")/../.."

[ $# -ge 2 ] || { sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 2; }
mode=$1
shift

device= backend= jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)
timeout= limit=0 native= executable= offline= identity= network=
while [ $# -gt 1 ]; do
	case $1 in
	--device=*) device=${1#--device=} ;;
	--backend=*) backend=${1#--backend=} ;;
	--runner=*) executable=${1#--runner=}
		[ -f "$executable" ] && [ -x "$executable" ] || { echo "$0: not an executable: $executable" >&2; exit 2; }
		case $executable in /*) ;; *) executable=$PWD/$executable ;; esac ;;
	--jobs=*) jobs=${1#--jobs=} ;;
	--timeout=*) timeout=${1#--timeout=} ;;
	--limit=*) limit=${1#--limit=} ;;
	--offline) offline=1 ;;
	--identity) identity=1 ;;
	--network) network=1 ;;
	--native) native=1 ;;
	-h|--help) sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"; exit 0 ;;
	*) echo "unknown option: $1" >&2; exit 2 ;;
	esac
	shift
done
release=$1
source tests/workers.sh
[[ $limit =~ ^[0-9]+$ ]] || { echo "$0: --limit must be a nonnegative integer" >&2; exit 2; }

if [ -z "$timeout" ]; then
	case $mode in
	frameworks) timeout=60 ;;
	*) timeout=15 ;;
	esac
fi

cache=${IPSWRUN_CACHE:-$HOME/Library/Caches/ipswrun/matrix}
results=${RESULTS:-$(mktemp -d "${TMPDIR:-/tmp}/ipswrun-survey.XXXXXX")}
mkdir -p "$results/bin" "$results/logs"

if [ -z "$executable" ]; then
	executable=$results/bin/ipswrun
	go build -o "$executable" ./cmd/ipswrun
	if [ "$(uname)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ -f hypervisor.entitlements ]; then
		codesign --force --sign - --entitlements hypervisor.entitlements "$executable" >/dev/null 2>&1 || true
	fi
fi

ipsw_flags=(--cache "$cache" --timeout "$timeout")
[ -z "$offline" ] || ipsw_flags+=(--offline)
[ -z "$device" ] || ipsw_flags+=(--device "$device")
[ -z "$identity" ] || ipsw_flags+=(--identity)
[ -z "$network" ] || ipsw_flags+=(--network)
[ -z "$backend" ] || ipsw_flags+=(--backend "$backend")

summarize_missing() {
	# Process.Unimplemented pads each count to at least four columns.
	awk '
	/^ipswrun: .*: not implemented/ { in_block=1; next }
	in_block && sub(/^ +[0-9]+× /, "") {
		line = $0
		sub(/, first from .*$/, "", line)
		sub(/ from .*$/, "", line)
		key = line
		if (!seen[FILENAME SUBSEP key]++) {
			count[key]++
			if (examples[key] == "") examples[key] = FILENAME
			else if (n_ex[key] < 5) examples[key] = examples[key] ", " FILENAME
			n_ex[key]++
		}
		next
	}
	in_block && !/^  / { in_block=0 }
	END {
		for (k in count) {
			ex = examples[k]
			gsub(/[^ ,]*\//, "", ex)
			gsub(/\.log/, "", ex)
			printf "%d\t%s\t%s\n", count[k], k, ex
		}
	}
	' "$@" 2>/dev/null | sort -t$'\t' -k1,1nr -k2,2
}

# How binaries are started: by a parent that waits for them, as on a Mac (native.pl).
parent='my $c = fork // die "fork: $!"; if (!$c) { exec { $ARGV[0] } @ARGV; exit 127 } waitpid($c, 0); exit($? & 127 ? 128 + ($? & 127) : $? >> 8)'

case $mode in
frameworks)
	echo "==> ipswrun --missing (${device:-Macmini9,1} $release)"
	"$executable" "${ipsw_flags[@]}" --missing "$release" tests/survey/frameworks.m 2>"$results/frameworks-missing.txt" | tee "$results/frameworks-guest.txt"
	if [ -s "$results/frameworks-missing.txt" ]; then
		echo
		echo "==> missing calls"
		cat "$results/frameworks-missing.txt"
	fi
	if [ -n "$native" ]; then
		clang -arch arm64 -fobjc-arc -framework Foundation -o "$results/bin/frameworks-native" tests/survey/frameworks.m
		echo
		echo "==> native macOS"
		"$results/bin/frameworks-native" | tee "$results/frameworks-native.txt"
		echo
		echo "==> diff (native vs ipswrun)"
		diff -u "$results/frameworks-native.txt" "$results/frameworks-guest.txt" || true
	fi
	;;

daemons|binaries)
	listfile="$results/$mode.tsv"
	"$executable" "${ipsw_flags[@]}" "$release" tests/survey/list.m "$mode" "$limit" > "$listfile"
	total=$(wc -l < "$listfile" | tr -d ' ')
	echo "Surveying $total $mode on ${device:-Macmini9,1} ($release), results in $results"

	# RESULTS may contain logs from a larger, earlier survey.
	logs=(/dev/null)
	idx=0
	while IFS=$'\t' read -r col1 rest; do
		idx=$((idx + 1))
		wait_for_slot
		if [ "$mode" = binaries ]; then
			name=$(basename "$col1")
			log="$results/logs/${idx}_${name}.log"
			# A program like yes writes without end: cap the log and record how the run ended.
			# perl forks it and exits as it did, a signal as a shell says it (128 + N).
			(set +e
				"$executable" "${ipsw_flags[@]}" --missing --cwd '~/tmp' "$release" system:/usr/bin/perl -e "$parent" "$col1" < /dev/null 2>&1 | perl tests/survey/cap.pl > "$log"
				status=("${PIPESTATUS[@]}")
				[ "${status[1]}" -eq 0 ] || exit 1
				printf '\nsurvey-exit: %s\n' "${status[0]}" >> "$log") &
		else
			label=$col1
			IFS=$'\t' read -r -a argv <<< "$rest"
			# Multiple plists can share a label and advertise different services.
			log="$results/logs/${idx}_${label}.log"
			if [ "${argv[0]}" != - ]; then
				name=${argv[0]%%,*}
				("$executable" "${ipsw_flags[@]}" --on-demand "$name" --missing --root "$release" tests/survey/lookup.c --guest-only "$name" < /dev/null > "$log" 2>&1 || true) &
			else
				prog=${argv[1]}
				args=("${argv[@]:2}")
				("$executable" "${ipsw_flags[@]}" --missing --root "$release" "system:$prog" ${args[@]+"${args[@]}"} < /dev/null > "$log" 2>&1 || true) &
			fi
		fi
		pids+=($!)
		logs+=("$log")
	done < "$listfile"
	finish_workers

	# Logs contain raw binary output (e.g. bzip2). Parse bytes so a malformed
	# multibyte sequence cannot abort awk before the runner's diagnostics.
	export LC_ALL=C
	if [ "$mode" = daemons ]; then
		# Include probes that stopped before lookup or send returned.
		awk -F '\t' -v dir="$results/logs" '$2 != "-" {
			path = dir "/" NR "_" $1 ".log"
			result = "no probe result"
			while ((getline line < path) > 0) {
				if (sub(/^survey: /, "", line)) { result = line; break }
			}
			close(path)
			print $1 "\t" result
		}' "$listfile" > "$results/messages.tsv"
		awk -F '\t' '$2 ~ /^queued message / { queued++ }
			END { printf "Mach probes: %d queued, %d failed or unconfirmed (messages.tsv)\n", queued, NR-queued }' "$results/messages.tsv"
	fi

	# A kext fault or a timeout can follow "every call made is implemented".
	awk '/^ipswrun: / && !/every call made is implemented|: not implemented/ {
		name = FILENAME
		sub(/^.*\//, "", name)
		print name "\t" $0
		nextfile
	}' "${logs[@]}" > "$results/stops.tsv"
	echo "Runs with other diagnostics: $(wc -l < "$results/stops.tsv" | tr -d ' ') (stops.tsv)"

	if [ -n "$offline" ]; then
		awk '/^ipswrun: .*not in local cache \(offline\)/ {
			print FILENAME "\t" $0
			nextfile
		}' "${logs[@]}" > "$results/cache-misses.tsv"
		echo "Runs interrupted by missing restore pages: $(wc -l < "$results/cache-misses.tsv" | tr -d ' ') (cache-misses.tsv)"
	fi

	summary="$results/blockers.tsv"
	summarize_missing "${logs[@]}" > "$summary"
	hit=$( (grep -l "not implemented" "${logs[@]}" 2>/dev/null || true) | wc -l | tr -d ' ')
	echo "Done: $hit / $total survey runs hit at least one unimplemented call."
	echo
	printf "COUNT\tMISSING CALL\tEXAMPLES\n"
	cat "$summary"
	;;

*)
	echo "unknown mode: $mode (expected frameworks, daemons, or binaries)" >&2
	exit 2
	;;
esac
