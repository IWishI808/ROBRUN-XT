@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c "$<mmbraw2.txt" -logo mmb6.log >nul 2>&1
findstr /i "ffff 0000" mmb6.log
