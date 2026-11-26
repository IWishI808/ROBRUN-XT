@echo off
cd /d D:\Games\rob-run-externa-build
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /O2 /GS- /D_CRT_SECURE_NO_WARNINGS src\loader\loader_main.c src\loader\mapper.c src\loader\service_util.c src\loader\asio2_blob.c src\common\sha256.c /link /MAP /SUBSYSTEM:CONSOLE /OUT:out\loader_map.exe advapi32.lib
if errorlevel 1 exit /b 1
findstr /i "aecc" out\loader_map.map
