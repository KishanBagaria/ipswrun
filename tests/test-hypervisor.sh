#!/bin/sh
# Runs `go test` with each compiled test binary ad-hoc signed with com.apple.security.hypervisor
# so native Hypervisor.framework tests execute on Apple Silicon macOS.
#
#   tests/test-hypervisor.sh [go test flags and packages...]
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENTITLEMENTS="$ROOT/hypervisor.entitlements"
WRAPPER="$(mktemp "${TMPDIR:-/tmp}/ipswrun-hvf-exec.XXXXXX")"
trap 'rm -f "$WRAPPER"' EXIT
cat >"$WRAPPER" <<EOF
#!/bin/sh
set -eu
codesign --force --sign - --entitlements "$ENTITLEMENTS" "\$1" >/dev/null 2>&1
exec "\$@"
EOF
chmod +x "$WRAPPER"
if [ "$#" -eq 0 ]; then
	set -- ./...
fi
exec go test -exec "$WRAPPER" "$@"
