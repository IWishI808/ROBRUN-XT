#!/usr/bin/env bash
# validate_on_customer.sh — deploy a built RR-EXT to a customer machine through the
# relay and validate it end to end, in one shot.
#
#   ./tools/audit/validate_on_customer.sh DESKTOP-90G0637 /tmp/rrout
#
# Expects <dir> to contain loader.exe and RR-EXT.exe from the same build.
# Prints PASS/FAIL against the acceptance criteria and exits non-zero on FAIL.
# A build is only publishable when every check passes.
set -uo pipefail

TARGET="${1:-}"
BUILD_DIR="${2:-/tmp/rrout}"
RELAY_HOST="${RELAY_HOST:-ringx.cc}"
RELAY_PORT="${RELAY_PORT:-13337}"
RELAY_PSK="${RELAY_PSK:-ringxcc}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
RTMP="${TMPDIR:-/tmp}/rr_validate"
mkdir -p "$RTMP"

die() { echo "FAIL: $*" >&2; exit 1; }

op() { python3 "$HERE/relay_operator.py" --host "$RELAY_HOST" --port "$RELAY_PORT" --psk "$RELAY_PSK" "$@"; }

[ -n "$TARGET" ] || die "usage: $0 <computer-name> [build-dir]"
[ -f "$BUILD_DIR/RR-EXT.exe" ] || die "missing $BUILD_DIR/RR-EXT.exe"
[ -f "$BUILD_DIR/loader.exe" ] || die "missing $BUILD_DIR/loader.exe"

echo "== build under test =="
shasum -a 256 "$BUILD_DIR/RR-EXT.exe" | awk '{print "  RR-EXT.exe sha256 = "toupper($1)}'
echo "  size = $(wc -c < "$BUILD_DIR/RR-EXT.exe" | tr -d ' ') bytes"

echo
echo "== waiting for $TARGET on the relay =="
found=0
for i in $(seq 1 40); do
    if op --list 2>/dev/null | grep -qi "$TARGET"; then found=1; echo "  present after $((i*10-10))s"; break; fi
    sleep 10
done
[ "$found" = "1" ] || die "$TARGET never appeared on the relay"

echo
echo "== deploying =="
op --target "$TARGET" \
   --upload "$BUILD_DIR/loader.exe" 'C:\Users\Public\rrv\loader.exe' \
   --upload "$BUILD_DIR/RR-EXT.exe" 'C:\Users\Public\rrv\RR-EXT.exe' \
   --cmd  "cmd /c 'C:\\Users\\Public\\rrv\\loader.exe --cleanup'" \
   --cmd  "Remove-Item C:\\Windows\\Temp\\robrun_diag.bin,C:\\Users\\Public\\rrv\\robrun_diag.bin -Force -ErrorAction SilentlyContinue" \
   --cmd  "cd C:\\Users\\Public\\rrv; cmd /c '.\\loader.exe --payload .\\RR-EXT.exe --target \"ROB RUN.exe\" --keep' 2>&1 | Select-String 'CHAIN_STAGE|UNITY_MODULES|keep'" \
   || die "deployment failed"

echo
echo "== letting the payload settle =="
sleep 30

echo "== reading the diagnostic record =="
got=0
for p in 'C:\Windows\Temp\robrun_diag.bin' 'C:\Users\Public\rrv\robrun_diag.bin'; do
    if op --target "$TARGET" --download "$p" "$RTMP/diag.bin" >/dev/null 2>&1; then got=1; break; fi
done
[ "$got" = "1" ] || die "could not download robrun_diag.bin (payload may not have started)"

python3 "$REPO/tools/read_diag.py" "$RTMP/diag.bin" || die "diag record failed to decode"
python3 "$REPO/tools/read_diag.py" --json "$RTMP/diag.bin" > "$RTMP/diag.json" \
    || die "diag json failed"

echo
echo "== verdict =="
python3 "$HERE/verdict.py" "$RTMP/diag.json"
exit $?
