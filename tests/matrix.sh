#!/bin/bash
# Runs a guest against every release that "all" stands for (ipswrun --releases) and diffs what each run reported
# against what is recorded for it in <where>/expected/<guest>/<build>.json, <where> being the folder
# tests/guests.txt says the guest is in.
#
#   tests/matrix.sh [--guest=NAME,...] [--device=PRODUCT] [--backend=NAME] [--jobs=N] [--runner=PATH] [--stream-compressed] [--update] [version prefix...]
#
#   --guest=NAME,...     of tests/guests.txt, instead of guest; all for every one
#   --device=PRODUCT     a device (iPhone11,2, AppleTV5,3, RealityDevice14,1, Watch7,1) to run its
#                        platform's guests (<where>/bin/ios, bin/tvos, bin/visionos, bin/watchos)
#                        against its releases, recorded in <where>/expected/<platform> (default: macOS)
#   --backend=NAME       CPU backend: auto, hypervisor, kvm, or unicorn (default: auto)
#   --runner=PATH        reuse a prebuilt ipswrun executable (already signed on macOS), relative to the repo root or absolute
#   --jobs=N             runs at once, of any guest and release (default: one per processor)
#   --stream-compressed  also run macOS 13 and 14, iOS 16 and 17, or watchOS, which download a 1.1–4.5 GB
#                        member each
#   --update             write the results to <where>/expected instead of diffing against it
#   version prefix       only the builds whose version starts with one of these (e.g. 15. 27.2)
#
# Downloads are kept per build in $IPSWRUN_CACHE (default ~/Library/Caches/ipswrun/matrix), so a
# second run fetches nothing. Each run's report, output and diagnostics are left in $RESULTS/<guest>
# (default a temporary directory). Needs jq. Exits 1 if any build differs from what is expected.
# The guests are built on a Mac; anywhere else they have to be in <where>/bin already.
set -u
cd "$(dirname "$0")/.."
list=tests/guests.txt

executable= guests=guest device= backend= jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1) stream= update= prefixes=()
for arg; do
	case $arg in
	--guest=*) guests=${arg#--guest=} ;;
	--device=*) device=${arg#--device=} ;;
	--backend=*) backend=${arg#--backend=} ;;
	--runner=*) executable=${arg#--runner=}
		[ -f "$executable" ] && [ -x "$executable" ] || { echo "$0: not an executable: $executable" >&2; exit 2; }
		case $executable in /*) ;; *) executable=$PWD/$executable ;; esac ;;
	--jobs=*) jobs=${arg#--jobs=} ;;
	--stream-compressed) stream=1 ;;
	--update) update=1 ;;
	-*) sed -n '2,19s/^# \{0,1\}//p' "$0"; exit 2 ;;
	*) prefixes+=("$arg") ;;
	esac
done

source tests/workers.sh || exit
cache=${IPSWRUN_CACHE:-$HOME/Library/Caches/ipswrun/matrix}
results=${RESULTS:-$(mktemp -d "${TMPDIR:-/tmp}/ipswrun-matrix.XXXXXX")} || exit
if [ -z "$executable" ]; then
	executable=$results/bin/ipswrun
	mkdir -p "$results/bin" || exit
	go build -o "$executable" ./cmd/ipswrun || exit
	if [ "$(uname)" = Darwin ] && [ "$(uname -m)" = arm64 ] && [ -f hypervisor.entitlements ]; then
		codesign --force --sign - --entitlements hypervisor.entitlements "$executable" >/dev/null 2>&1 || true
	fi
fi
# all is every guest of the list that is run by itself.
[ "$guests" != all ] || guests=$(awk -F'\t' '$2 != "" && $1 !~ /^#/ && $4 != "beside" { print $1 }' $list | sort -u | tr '\n' ' ')

# A device runs its platform: its own guests, expectations and releases.
platform=macos sub= device_flags=()
case $device in
'') ;;
iPhone* | iPad* | iPod*) platform=ios ;;
AppleTV*) platform=tvos ;;
RealityDevice*) platform=visionos ;;
Watch*) platform=watchos ;;
*)
	echo "$0: no guests are built for $device: an iPhone, iPad, iPod, AppleTV, RealityDevice or Watch has them" >&2
	exit 2
	;;
esac
[ $platform = macos ] || sub=/$platform
[ -z "$device" ] || device_flags=(--device "$device")
backend_flags=()
[ -z "$backend" ] || backend_flags=(--backend "$backend")

# compressed says whether a version keeps its shared cache in a deflated member, which only
# --stream-compressed reads: macOS 13 and 14, iOS 16 and 17, and every watchOS, which comes as an
# update's payload (4.4 GB for 26.0, and 14 GB more once it is unpacked).
compressed() {
	case $platform:$1 in macos:13.* | macos:14.* | ios:16.* | ios:17.* | watchos:*) return 0 ;; esac
	return 1
}

# The releases to run, as "version build" lines, and those left out.
release_list=$("$executable" ${device_flags[@]+"${device_flags[@]}"} --releases) || exit 1
releases=() skipped=()
while IFS=$'\t' read -r version build _; do
	[ -n "$version" ] && [ -n "$build" ] || { echo "$0: invalid release list from $executable" >&2; exit 1; }
	if [ ${#prefixes[@]} -gt 0 ]; then
		wanted=
		for prefix in "${prefixes[@]}"; do
			case $version in "$prefix"*) wanted=1 ;; esac
		done
		[ -n "$wanted" ] || continue
	fi
	if compressed "$version" && [ -z "$stream" ]; then
		skipped+=("$(printf '%-8s %-8s skipped (needs --stream-compressed)' "$version" "$build")")
		continue
	fi
	releases+=("$version $build")
done <<<"$release_list"
# A version given that no release listed has would be run on nothing, and pass.
for prefix in ${prefixes[@]+"${prefixes[@]}"}; do
	case "
$release_list" in *"
$prefix"*) ;; *)
		echo "$0: no release listed is $prefix (see $executable --releases)" >&2
		exit 2
		;;
	esac
done

# run_one runs $guest against one release and leaves its verdict, and what to show with it, in
# $out/$build.verdict. Each release has its own cache directory, which several runs can share.
run_one() {
	local version=$1 build=$2 flags=() verdict status
	! compressed "$version" || flags=(--stream-compressed)
	flags+=(${device_flags[@]+"${device_flags[@]}"} ${backend_flags[@]+"${backend_flags[@]}"})
	local home=$out/$build.home report=$out/$build.report.json
	rm -rf "$home" "$report"
	mkdir -p "$home" "$cache/$build"
	# ${flags[@]+…}: an empty array is "unbound" to the bash 3.2 that macOS ships.
	local runner=("$executable" ${flags[@]+"${flags[@]}"} ${options[@]+"${options[@]}"} --cache "$cache/$build" --home "$home")
	if [ "${#args[@]}" -eq 1 ] && [ "${args[0]}" = @first-output ]; then
		local first
		if ! first=$("${runner[@]}" "$build" "$bin/$guest" 2>"$out/$build.first.err" </dev/null); then
			echo "$version $build first run failed (see $out/$build.first.err)" >"$out/$build.verdict"
			return 1
		fi
		args=("$first")
	fi
	${feeder[@]+"${feeder[@]}"} "${runner[@]}" --report "$report" "$build" "$bin/$guest" ${args[@]+"${args[@]}"} >"$out/$build.out" 2>"$out/$build.err" </dev/null
	status=$?

	# What a build is expected to reproduce: its identity, the guest's exit status and its output.
	# Transfer sizes and timings depend on the cache and the network, so they are left out. A run
	# that stopped wrote no report; its status (70) stands in.
	[ -s "$report" ] || echo '{}' >"$report"
	jq -S --arg version "$version" --arg build "$build" --argjson status "$status" --rawfile output "$out/$build.out" \
		'{version: (.version // $version), build: (.build // $build), cache_uuid, exit_code: (.exit_code // $status), output: $output}' \
		"$report" >"$out/$build.json" || return 1

	if [ "$status" -eq 70 ] && grep -q 'requires the hypervisor or kvm backend' "$out/$build.err"; then
		# A guest run on several CPUs (--cpus), where the only backend is unicorn's one: it is
		# not run here, and nothing is said of it.
		verdict='skipped (needs several CPUs: the hypervisor or kvm backend)'
	elif [ -n "$update" ]; then
		mkdir -p "$expected" && cp "$out/$build.json" "$expected/" || return 1
		verdict=recorded
	elif [ ! -e "$expected/$build.json" ]; then
		verdict='no expectation (run with --update)'
	elif diff -u "$expected/$build.json" "$out/$build.json" >"$out/$build.diff"; then
		verdict=ok
	else
		verdict=DIFFERS
	fi
	{
		printf '%-8s %-8s exit %-3s %s\n' "$version" "$build" "$status" "$verdict"
		[ "$verdict" != DIFFERS ] || sed 's/^/    /' "$out/$build.diff"
		[ "$status" -ne 70 ] || [ "$verdict" = ok ] || [ "${verdict#skipped}" != "$verdict" ] || tail -n 5 "$out/$build.err" | sed 's/^/    /'
	} >"$out/$build.verdict" || return 1
	case $verdict in
	DIFFERS|'no expectation'*) return 1 ;;
	esac
}

# Every guest's runs share the $jobs slots.
# Collect only these workers' statuses. RESULTS can also contain verdicts
# from previous runs for a different platform or release.
failed=0
for guest in ${guests//,/ }; do
	# Where the list has the guest, for this platform, and how it says to run it: ipswrun's flags,
	# and after -- the guest's own arguments. A guest it has not for the platform is not run.
	line=$(awk -F'\t' -v name="$guest" -v platform=$platform '$1 == name && index("," $3 ",", "," platform ",") && $4 != "beside" { print $2 "\t" $4; exit }' $list)
	[ -n "$line" ] || continue
	where=${line%%$'\t'*} how=${line#*$'\t'}
	bin=$where/bin$sub
	if [ "$(uname)" = Darwin ]; then
		make -s -C "$where" PLATFORM=$platform "bin$sub/$guest" || exit
	elif [ ! -x "$bin/$guest" ]; then
		echo "$bin/$guest is not there, and is built on a Mac" >&2
		exit 1
	fi
	out=$results/$guest expected=$where/expected$sub/$guest args=() options=() feeder=()
	mkdir -p "$out" || exit
	eval "words=($how)"
	past=
	for word in ${words[@]+"${words[@]}"}; do
		if [ -z "$past" ] && [ "$word" = -- ]; then
			past=1
		elif [ -z "$past" ] && [ "$word" = @feed ]; then
			feeder=(tests/feed.sh)
		elif [ -n "$past" ]; then
			args+=("$word")
		else
			options+=("$word")
		fi
	done

	for release in ${releases[@]+"${releases[@]}"}; do
		wait_for_slot || failed=1
		run_one $release &
		pids+=($!)
	done
done
finish_workers || failed=1

for guest in ${guests//,/ }; do
	if [ -z "$(awk -F'\t' -v name="$guest" -v platform=$platform '$1 == name && index("," $3 ",", "," platform ",") && $4 != "beside" { print 1; exit }' $list)" ]; then
		[ -n "$(awk -F'\t' -v name="$guest" '$1 == name { print 1; exit }' $list)" ] || { echo "== $guest: not in $list"; failed=1; continue; }
		echo "== $guest: not run on $platform"
		continue
	fi
	[ "$guests" = "$guest" ] || echo "== $guest"
	out=$results/$guest
	for release in ${releases[@]+"${releases[@]}"}; do
		cat "$out/${release#* }.verdict" || failed=1
	done
done
[ ${#skipped[@]} -eq 0 ] || printf '%s\n' "${skipped[@]}"

echo "results in $results"
exit $failed
