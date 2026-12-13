# Shared by matrix.sh and survey/run.sh. Record each background PID in
# pids immediately after starting it. Only reap this run's workers.
if ! [[ ${jobs-} =~ ^[1-9][0-9]*$ ]]; then
	echo "$0: --jobs must be a positive integer" >&2
	exit 2
fi
pids=()

finish_workers() {
	local pid failed=0
	for pid in ${pids[@]+"${pids[@]}"}; do
		wait "$pid" || failed=1
	done
	pids=()
	return "$failed"
}

# macOS ships Bash 3.2, without wait -n. While full, reap all finished
# workers so one slow guest can't leave the other slots idle.
wait_for_slot() {
	local pid running=() failed=0
	while [ "${#pids[@]}" -ge "$jobs" ]; do
		if [ "$jobs" -eq 1 ]; then
			finish_workers
			return
		fi
		running=()
		for pid in "${pids[@]}"; do
			if kill -0 "$pid" 2>/dev/null; then
				running+=("$pid")
			else
				wait "$pid" || failed=1
			fi
		done
		pids=(${running[@]+"${running[@]}"})
		[ "${#pids[@]}" -lt "$jobs" ] || sleep 0.05
	done
	return "$failed"
}
