#!/usr/bin/env bash
# Build the tiny virtual-pointer helper (needs gcc, wayland-scanner, libwayland-client and wlr-protocols).
set -euo pipefail
out=${1:?usage: build-virtual-pointer.sh OUTPUT}
here=$(cd "$(dirname "$0")" && pwd)
xml=""
for d in /usr/share/wlr-protocols/unstable /usr/share/wlr-protocols; do
  [ -f "$d/wlr-virtual-pointer-unstable-v1.xml" ] && xml="$d/wlr-virtual-pointer-unstable-v1.xml"
done
[ -n "$xml" ] || { echo "wlr-virtual-pointer protocol XML not found (install wlr-protocols)" >&2; exit 1; }
command -v gcc >/dev/null && command -v wayland-scanner >/dev/null || { echo "need gcc and wayland-scanner" >&2; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
wayland-scanner client-header "$xml" "$tmp/wlr-virtual-pointer-unstable-v1-client-protocol.h"
wayland-scanner private-code "$xml" "$tmp/wlr-virtual-pointer-unstable-v1-protocol.c"
gcc -O2 -Wall -I"$tmp" -o "$out" "$here/virtual-pointer.c" "$tmp/wlr-virtual-pointer-unstable-v1-protocol.c" -lwayland-client
