@echo off
cd /d D:\Games\rob-run-externa-build
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z C:\Windows\MEMORY.DMP -c ".symfix; .reload nt; dt nt!_KPROCESS; dt nt!_EPROCESS; q" -logo offs.log >nul 2>&1
findstr /i "0x28 0x1d0 0x338 Directory DirBase dtb Image" offs.log
