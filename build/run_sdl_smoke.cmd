@echo off
setlocal
cd /d D:\Games\rob-run-externa-build
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl /nologo /c /O2 /GS- /DSDL_STATIC_LIB /Ithird_party\SDL2-2.30.10\include build\sdl_native_smoke.c /Fo:native_smoke.obj
if errorlevel 1 exit /b 1
link /nologo /NODEFAULTLIB /ENTRY:PayloadEntry /SUBSYSTEM:NATIVE /BASE:0x180000000 /DYNAMICBASE:NO /OUT:out\native-smoke.exe native_smoke.obj third_party\SDL2-2.30.10\lib\x64\SDL2-static.lib libcmt.lib libvcruntime.lib libucrt.lib kernel32.lib user32.lib gdi32.lib winmm.lib imm32.lib ole32.lib oleaut32.lib version.lib setupapi.lib advapi32.lib uuid.lib shell32.lib
if errorlevel 1 exit /b 1
cl /nologo /O2 build\sdl_smoke_loader.c src\loader\mapper.c /link /SUBSYSTEM:CONSOLE /OUT:out\sdl-smoke-loader.exe
if errorlevel 1 exit /b 1
out\sdl-smoke-loader.exe
