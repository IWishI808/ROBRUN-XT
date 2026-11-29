@echo off
cd /d D:\Games\rob-run-externa-debug
taskkill /im cdb.exe /f >nul 2>&1
"C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe" -z MEMORY.DMP -c ".symfix; .reload nt; r @$t0 = poi(nt!MmPhysicalMemoryBlock); .for (; @$t0 != 0; @$t0 = poi(@$t0)) { .printf /D \"RANGE base=%x count=%x\n\", poi(@$t0+8), poi(@$t0+0xc); } ; q" -logo mmb3.log >nul 2>&1
findstr /i "RANGE" mmb3.log
