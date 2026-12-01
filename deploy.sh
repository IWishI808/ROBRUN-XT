#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

PULL=0
case "${1:-}" in
    "") ;;
    --pull) PULL=1 ;;
    -h|--help)
        printf 'Usage: ./deploy.sh [--pull]\n\n'
        printf 'Build on ring1-win, deploy loader.exe and RR-EXT.exe to ring1-amd,\n'
        printf 'then clean up and launch against ROB RUN.exe.\n\n'
        printf '  --pull  Run git pull --ff-only before packaging.\n'
        exit 0
        ;;
    *)
        printf 'Unknown option: %s\nUsage: ./deploy.sh [--pull]\n' "$1" >&2
        exit 2
        ;;
esac

if (( $# > 1 )); then
    printf 'Too many arguments.\nUsage: ./deploy.sh [--pull]\n' >&2
    exit 2
fi

if (( PULL )); then
    printf '\n==> Pulling latest changes (fast-forward only)\n'
    git pull --ff-only
fi

WORK_DIR="${ROBRUN_DEPLOY_TMP:-${TMPDIR:-/tmp}/rob-run-deploy}"
mkdir -p "$WORK_DIR"
printf '\n==> Packaging source\n'
tar czf "$WORK_DIR/src.tgz" src build tests tools

printf '\n==> Building on ring1-win\n'
python3 tools/win_ssh.py -H ring1-win put "$WORK_DIR/src.tgz" "D:\robrun-src.tgz"
python3 tools/win_ssh.py -H ring1-win run "cd D:\Games\rob-run-externa-build; tar xzf D:\robrun-src.tgz; cmd /c build\build.cmd"

printf '\n==> Fetching build artifacts\n'
python3 tools/win_ssh.py -H ring1-win get "D:\Games\rob-run-externa-build\out\loader.exe" "$WORK_DIR/loader.exe"
python3 tools/win_ssh.py -H ring1-win get "D:\Games\rob-run-externa-build\out\RR-EXT.exe" "$WORK_DIR/RR-EXT.exe"

printf '\n==> Deploying to ring1-amd\n'
python3 tools/win_ssh.py -H ring1-amd put "$WORK_DIR/loader.exe" "C:\Users\yo\rob-run-externa\loader.exe"
python3 tools/win_ssh.py -H ring1-amd put "$WORK_DIR/RR-EXT.exe" "C:\Users\yo\rob-run-externa\RR-EXT.exe"

printf '\n==> Running loader on ring1-amd\n'
python3 tools/win_ssh.py -H ring1-amd run "cd C:\Users\yo\rob-run-externa; .\loader.exe --cleanup; .\loader.exe --target 'ROB RUN.exe'"

printf '\nDeployment command completed. Artifacts: %s\n' "$WORK_DIR"
