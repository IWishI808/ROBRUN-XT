@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -y -z robrun-host2.dmp -c "~1 r; u 18001fa0 L1c; q" -logo dump5.log >nul 2>&1
findstr /i "rip= rsp= rax= rcx= rdx= r8= r9= 18001fa 18001fb 18001fc 18001fd 18001fe 18001ff 1800200 1800201 1800202 1800203 1800204" dump5.log
