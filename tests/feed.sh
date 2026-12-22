#!/bin/bash
# Runs a program with a pipe for its standard input, and writes to that what the program asks
# for, when it asks: a line "feed TEXT" that it prints has TEXT written, and a line "feed" alone
# has the pipe closed. What it prints is passed on, those lines too, and its exit status is this
# one's. The same for a guest under ipswrun as for the program itself on a Mac.
#
#   tests/feed.sh COMMAND [ARGUMENT...]
set -u
folder=$(mktemp -d "${TMPDIR:-/tmp}/ipswrun-feed.XXXXXX") || exit
trap 'rm -f "$folder/out"; rmdir "$folder"' EXIT
mkfifo "$folder/out" || exit
exec 3>&1
{
	trap '' PIPE # the program may be gone before it is written to
	while IFS= read -r line; do
		printf '%s\n' "$line" >&3
		case $line in
		feed) exec >&- ;;
		'feed '*) printf %s "${line#feed }" ;;
		esac
	done <"$folder/out"
} | "$@" 3>&- >"$folder/out"
exit "${PIPESTATUS[1]}"
