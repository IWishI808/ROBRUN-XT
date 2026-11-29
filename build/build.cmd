@echo off
rem Build rob-run-externa payload + loader with MSVC (VS 18 Community).
rem Payload: freestanding PE32+ image, no CRT, no imports, base 0x180000000.
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (echo VCVARS_FAIL & exit /b 1)
if not exist out mkdir out
del /q *.obj 2>nul
del /q out\RR-EXT.exe out\payload.bin out\loader.exe 2>nul

echo === payload ===
cl /nologo /c /O2 /Oi- /GS- /D_CRT_SECURE_NO_WARNINGS src\payload\payload_main.c src\common\engine_core.c
if errorlevel 1 (echo PAYLOAD_COMPILE_FAIL & exit /b 1)
ml64 /nologo /c /Fo chkstk.obj src\common\chkstk.asm
if errorlevel 1 (echo PAYLOAD_ASM_FAIL & exit /b 1)
link /nologo /NODEFAULTLIB /ENTRY:PayloadEntry /SUBSYSTEM:NATIVE /BASE:0x180000000 /DYNAMICBASE:NO /OUT:out\RR-EXT.exe payload_main.obj engine_core.obj chkstk.obj
if errorlevel 1 (echo PAYLOAD_LINK_FAIL & exit /b 1)

echo === loader ===
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_asuscert.ps1
if errorlevel 1 (echo ASUSCERT_FAIL & exit /b 1)
rc /nologo /fo asuscert.res loader_asuscert.rc
if errorlevel 1 (echo RC_FAIL & exit /b 1)
cl /nologo /O2 /GS- /D_CRT_SECURE_NO_WARNINGS src\loader\loader_main.c src\loader\mapper.c src\loader\service_util.c src\loader\mpnotify_patch.c src\loader\rammap.c src\loader\ntkrnldata.c src\loader\probe.c src\loader\physmem_dacl.c src\loader\smbios.c src\loader\asio2_blob.c src\common\sha256.c /link /SUBSYSTEM:CONSOLE /OUT:out\loader.exe advapi32.lib psapi.lib asuscert.res
if errorlevel 1 (echo LOADER_BUILD_FAIL & exit /b 1)

del /q *.obj 2>nul
echo BUILD_OK
for %%f in (out\RR-EXT.exe out\loader.exe) do @for %%s in (%%f) do @echo %%f %%~zs bytes
exit /b 0
