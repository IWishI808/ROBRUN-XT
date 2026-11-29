@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c ".symfix; .reload nt; dq nt!MmPhysicalMemoryBlock L1; dt nt!_MMPFNRANGE poi(nt!MmPhysicalMemoryBlock); q" -logo mmb.log >nul 2>&1
findstr /i "MMPFNRANGE MmPhysicalMemoryBlock BasePage PageCount 00000000`" mmb.log
