#!/bin/bash
# Exercise run.sh with an endless-line prompt, a late diagnostic and a
# nonzero runner exit. No restore image or native survey needed.
set -euo pipefail
cd "$(dirname "$0")/../.."
export RESULTS=$(mktemp -d)
trap 'rm -rf "$RESULTS"' EXIT
cat > "$RESULTS/runner" <<'RUNNER'
#!/bin/bash
case "$*" in
*tests/survey/list.m*) echo /bin/probe ;;
*) perl -e 'print "start\nsurvey-exit: 0\n", "> " x 1500000 or die; close STDOUT or die' || exit 141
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
python3 tests/survey/score.py "$RESULTS"
grep -q $'^/bin/probe\twait\t' "$RESULTS/scored.tsv"
