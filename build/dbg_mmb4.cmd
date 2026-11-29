@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c "$<mmbcmd.txt" -logo mmb4.log >nul 2>&1
findstr /i "RANGE" mmb4.log
