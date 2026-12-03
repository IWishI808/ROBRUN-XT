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
# Diagnostics only: stage in the customer's %TEMP%, never in a system directory.
CUST_TEMP="$(op --target "$TARGET" --cmd 'Write-Output $env:TEMP' | grep -E '^[A-Za-z]:\\' | tail -n1 | tr -d '\r')"
[ -n "$CUST_TEMP" ] || die "could not resolve %TEMP% on $TARGET"
WORKDIR="${CUST_TEMP}\\rr_test"
op --target "$TARGET" \
   --cmd "New-Item -ItemType Directory -Force -Path '$WORKDIR' | Out-Null; Write-Output ('workdir=' + (Test-Path '$WORKDIR'))" \
   || die "could not create the work directory on the target"

# Large transfers over the relay drop the pipe occasionally; retry a few times.
put() {
    local local_path="$1" remote_path="$2" i
    for i in 1 2 3 4; do
        if op --target "$TARGET" --upload "$local_path" "$remote_path" 2>&1 | grep -q "OK: wrote"; then
            echo "  uploaded $(basename "$local_path")"
            return 0
        fi
        echo "  upload attempt $i failed, retrying..."
        sleep 3
    done
    return 1
}

put "$BUILD_DIR/loader.exe" "$WORKDIR\loader.exe" || die "could not upload loader.exe"
put "$BUILD_DIR/RR-EXT.exe" "$WORKDIR\RR-EXT.exe" || die "could not upload RR-EXT.exe"

# If multiple ROB RUN.exe processes exist (e.g. a 45MB stub alongside the live game),
# pick the one with the largest WorkingSet64 so we never latch onto a zombie stub.
GAME_PID="$(op --target "$TARGET" --cmd 'Get-Process -Name "ROB RUN" -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 1 -ExpandProperty Id' | grep -E '^[0-9]+$' | tail -n1 | tr -d '\r')"
if [ -n "$GAME_PID" ]; then
    echo "  targeting ROB RUN.exe pid=$GAME_PID"
    LAUNCH_ARG="--pid $GAME_PID"
else
    LAUNCH_ARG='--target "ROB RUN.exe"'
fi

op --target "$TARGET" \
   --cmd  "cmd /c '$WORKDIR\\loader.exe --cleanup'" \
   --cmd  "Remove-Item '$CUST_TEMP\\robrun_diag.bin','$WORKDIR\\robrun_diag.bin','C:\\Windows\\Temp\\robrun_diag.bin' -Force -ErrorAction SilentlyContinue" \
   --cmd  "cd '$WORKDIR'; cmd /c '.\\loader.exe --payload .\\RR-EXT.exe $LAUNCH_ARG --keep' 2>&1 | Select-String 'CHAIN_STAGE|UNITY_MODULES|keep'" \
   || die "deployment failed"

echo
echo "== letting the payload settle =="
sleep 30

echo "== reading the diagnostic record =="
rm -f "$RTMP/diag.bin"
got=0
for p in "$CUST_TEMP\robrun_diag.bin" "$WORKDIR\robrun_diag.bin" 'C:\Windows\Temp\robrun_diag.bin'; do
    if op --target "$TARGET" --download "$p" "$RTMP/diag.bin" >/dev/null 2>&1 && [ -s "$RTMP/diag.bin" ]; then
        got=1
        break
    fi
done
[ "$got" = "1" ] || die "could not download robrun_diag.bin (payload may not have started)"

python3 "$REPO/tools/read_diag.py" "$RTMP/diag.bin" || die "diag record failed to decode"
python3 "$REPO/tools/read_diag.py" --json "$RTMP/diag.bin" > "$RTMP/diag.json" \
    || die "diag json failed"

echo
echo "== verdict =="
python3 "$HERE/verdict.py" "$RTMP/diag.json"
exit $?
