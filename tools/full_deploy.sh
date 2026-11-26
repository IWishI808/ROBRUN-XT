#!/bin/zsh
# Build on ENZO and deploy artifacts to the run directories.
set -e
cd "$(dirname "$0")/.."
TMP=/private/var/folders/yk/l1rxpx2n20v1m25z_k4wfz4c0000gn/T/opencode
tar czf $TMP/src.tgz src build tests tools
python3 tools/win_ssh.py -H ring1-win put $TMP/src.tgz "D:\robrun-src.tgz"
python3 tools/win_ssh.py -H ring1-win run "cd D:\Games\rob-run-externa-build; tar xzf D:\robrun-src.tgz; cmd /c build\build.cmd 2>&1 | findstr /i \"BUILD_OK bytes FAIL error\""
python3 tools/win_ssh.py -H ring1-win get "D:\Games\rob-run-externa-build\out\loader.exe" $TMP/loader.exe
python3 tools/win_ssh.py -H ring1-win get "D:\Games\rob-run-externa-build\out\payload.bin" $TMP/payload.bin
# ENZO run dir
python3 tools/win_ssh.py -H ring1-win run "Copy-Item D:\Games\rob-run-externa-build\out\loader.exe,D:\Games\rob-run-externa-build\out\payload.bin D:\Games\rob-run-externa-run\ -Force"
# ring1-amd run dir (best effort)
python3 tools/win_ssh.py -H ring1-amd put $TMP/loader.exe "C:\Users\yo\rob-run-externa\loader.exe" 2>/dev/null || echo "amd deploy skipped"
python3 tools/win_ssh.py -H ring1-amd put $TMP/payload.bin "C:\Users\yo\rob-run-externa\payload.bin" 2>/dev/null || echo "amd payload skipped"
echo DEPLOY_DONE
