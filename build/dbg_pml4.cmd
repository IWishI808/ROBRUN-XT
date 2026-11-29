@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c ".symfix; .reload nt; !dq 1ae000 L10; !dq 1aeff8 L1; q" -logo pml4.log >nul 2>&1
findstr /i "1ae" pml4.log
