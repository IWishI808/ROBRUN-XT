@echo off
rem Build rob-run-externa payload + loader with MSVC (VS 18 Community).
rem Payload: static SDL2/CRT PE32+ image, base 0x180000000.
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 (echo VCVARS_FAIL & exit /b 1)
if not exist out mkdir out
del /q *.obj 2>nul
del /q out\RR-EXT.exe out\payload.bin out\loader.exe 2>nul

echo === SDL2 ===
"C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" third_party\SDL2-2.30.10\VisualC\SDL\SDL.vcxproj /t:Build /p:Configuration=Release /p:Platform=x64 /p:TargetName=SDL2-static /p:OutDir=%CD%\third_party\SDL2-2.30.10\lib\x64 >nul
if errorlevel 1 (echo SDL2_BUILD_FAIL & exit /b 1)

echo === payload ===
cl /nologo /c /O2 /Oi- /GS- /D_CRT_SECURE_NO_WARNINGS /DSDL_STATIC_LIB /Ithird_party\SDL2-2.30.10\include src\payload\payload_main.c src\payload\features_diag.c src\common\engine_core.c
if errorlevel 1 (echo PAYLOAD_COMPILE_FAIL & exit /b 1)
ml64 /nologo /c /Fo chkstk.obj src\common\chkstk.asm
if errorlevel 1 (echo PAYLOAD_ASM_FAIL & exit /b 1)
link /nologo /NODEFAULTLIB /ENTRY:mainCRTStartup /SUBSYSTEM:NATIVE /BASE:0x180000000 /DYNAMICBASE:NO /OUT:out\RR-EXT.exe payload_main.obj features_diag.obj engine_core.obj chkstk.obj third_party\SDL2-2.30.10\lib\x64\SDL2-static.lib libcmt.lib libvcruntime.lib libucrt.lib kernel32.lib user32.lib gdi32.lib winmm.lib imm32.lib ole32.lib oleaut32.lib version.lib setupapi.lib advapi32.lib uuid.lib shell32.lib
if errorlevel 1 (echo PAYLOAD_LINK_FAIL & exit /b 1)

echo === loader ===
powershell -NoProfile -ExecutionPolicy Bypass -File tools\make_asuscert.ps1
if errorlevel 1 (echo ASUSCERT_FAIL & exit /b 1)
rc /nologo /fo asuscert.res loader_asuscert.rc
if errorlevel 1 (echo RC_FAIL & exit /b 1)
ml64 /nologo /c /Ithird_party /Ithird_party\themida /Fo SecureEngineMacros.obj third_party\themida\SecureEngineMacros.asm
if errorlevel 1 (echo LOADER_ASM_FAIL & exit /b 1)
cl /nologo /O2 /GS- /D_CRT_SECURE_NO_WARNINGS /Ithird_party\themida src\loader\loader_main.c src\loader\mapper.c src\loader\service_util.c src\loader\mpnotify_patch.c src\loader\physmem_dacl.c src\loader\ntkrnldata.c src\loader\cloud_fetch.c src\loader\rammap.c src\loader\probe.c src\loader\smbios.c src\loader\asio2_blob.c src\loader\il2cpp_meta.c src\common\sha256.c SecureEngineMacros.obj /link /SUBSYSTEM:CONSOLE /OUT:out\loader.unprotected.exe advapi32.lib psapi.lib winhttp.lib asuscert.res
if errorlevel 1 (echo LOADER_BUILD_FAIL & exit /b 1)
if exist "C:\Users\yo\Themida\Themida.exe" (
    echo === Themida 3.2.6.0 protection ===
    powershell -NoProfile -Command "$tmd = Get-Content 'build\loader_themida.tmd' -Raw; $in = (Resolve-Path 'out\loader.unprotected.exe').Path; $out = Join-Path (Resolve-Path 'out').Path 'loader.exe'; $tmd = $tmd -replace 'INPUT_FILE_NAME=.*', ('INPUT_FILE_NAME=' + $in) -replace 'OUTPUT_FILE_NAME=.*', ('OUTPUT_FILE_NAME=' + $out); Set-Content 'out\loader_active.tmd' -Value $tmd -Encoding ASCII"
    "C:\Users\yo\Themida\Themida.exe" /protect "%CD%\out\loader_active.tmd" /shareconsole
    if not exist out\loader.exe (echo THEMIDA_PROTECT_FAIL & exit /b 1)
) else (
    copy /y out\loader.unprotected.exe out\loader.exe >nul
)

del /q *.obj 2>nul
echo BUILD_OK
for %%f in (out\RR-EXT.exe out\loader.exe) do @for %%s in (%%f) do @echo %%f %%~zs bytes
exit /b 0
