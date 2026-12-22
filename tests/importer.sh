#!/bin/sh
# Builds a program of another module that imports ipswrun, as `go get` leaves one: nothing of this
# module's go.mod that is for the main module alone (a replace) reaches it.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$(mktemp -d "${TMPDIR:-/tmp}/ipswrun-importer.XXXXXX")"
trap 'rm -rf "$DIR"' EXIT
cd "$DIR"
cat >main.go <<'EOF'
package main

import (
	"github.com/KishanBagaria/ipswrun/emulator"
	"github.com/KishanBagaria/ipswrun/rangefs"
	"github.com/KishanBagaria/ipswrun/releases"
)

func main() { _, _, _ = releases.Select, rangefs.Open, emulator.RunBuild }
EOF
go mod init example.com/importer
go mod edit -require=github.com/KishanBagaria/ipswrun@v0.0.0 -replace="github.com/KishanBagaria/ipswrun=$ROOT"
go mod tidy
go build -o importer .
