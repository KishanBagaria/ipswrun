#!/bin/bash
# Exercise run.sh with an endless-line prompt, a late diagnostic and a
# nonzero runner exit. No restore image or native survey needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
RESULTS=$(mktemp -d)
export RESULTS
trap 'rm -rf "$RESULTS"' EXIT
cat > "$RESULTS/runner" <<'RUNNER'
#!/bin/bash
case "$*" in
*tests/survey/list.m*) printf '/bin/probe\n/bin/short\n/bin/binary\n' ;;
*spawn.c\ /bin/binary) printf '\377\000\376\nipswrun: test: binary diagnostic\n'; exit 1 ;;
*spawn.c\ /bin/short) printf 'survey-exit: 0\nprompt> ipswrun: test: not implemented\n     1× missing_test\n'; exit 2 ;;
*) perl -e 'print "start\n", "> " x 1500000 or die; close STDOUT or die' || exit 141
	echo 'ipswrun: timed out' >&2
	exit 70 ;;
esac
RUNNER
chmod +x "$RESULTS/runner"
tests/survey/run.sh binaries --runner="$RESULTS/runner" test
log="$RESULTS/logs/1_probe.log"
[ "$(wc -c < "$log")" -le 2000000 ]
grep -q '^start$' "$log"
grep -q '^ipswrun: timed out$' "$log"
grep -q '^survey-exit: 70$' "$log"
grep -q $'^1\tmissing_test\t' "$RESULTS/blockers.tsv"
grep -q $'^3_binary.log\tipswrun: test: binary diagnostic$' "$RESULTS/stops.tsv"
python3 tests/survey/score.py "$RESULTS"
grep -q $'^/bin/probe\twait\t' "$RESULTS/scored.tsv"
grep -q $'^/bin/short\texit 2\t' "$RESULTS/scored.tsv"
