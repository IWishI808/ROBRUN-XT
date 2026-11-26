@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -y -z stuck2.dmp -c "~*r; ~*k 5; q" -logo d3.log >nul 2>&1
findstr /i "rip= Id: 1800 RtlUser WaitFor WorkerFactory BaseThread" d3.log
