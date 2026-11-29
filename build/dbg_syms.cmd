@echo off
cd /d D:\Games\rob-run-externa-build
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z C:\Windows\MEMORY.DMP -c ".symfix; .reload nt; ? nt; x nt!MmPhysicalMemoryBlock; x nt!PsInitialSystemProcess; q" -logo syms.log >nul 2>&1
findstr /i "MmPhysical PsInitial fffff" syms.log
