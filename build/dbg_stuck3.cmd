@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z stuck3.dmp -c ".echo STUCKDUMP; ~*r; ~*k 4; q" -logo d3c.log >nul 2>&1
findstr /i "rip= rsp= STUCKDUMP Id:" d3c.log
