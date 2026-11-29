@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c "$<mmbraw.txt" -logo mmb5.log >nul 2>&1
findstr /i "0088 0098" mmb5.log
