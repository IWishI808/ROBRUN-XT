@echo off
cd /d C:\Users\yo\rob-run-externa
del loop.txt >nul 2>&1
for /l %%i in (1,1,10) do (
  taskkill /im mpnotify.exe /f >nul 2>&1
  del sys-run.txt >nul 2>&1
  move sys-run.txt run_%%i.txt >nul 2>&1
  loader.exe --keep --target "ROB RUN.exe" > sys-run.txt 2>&1
  findstr /c:"SMOKE_VERIFIED=1" sys-run.txt >nul
  if not errorlevel 1 (
    echo ATTEMPT %%i SMOKE_OK>> loop.txt
    goto :done
  )
  echo ATTEMPT %%i fail>> loop.txt
  findstr /c:"ROBRUN_STATUS=" sys-run.txt >> loop.txt
  timeout /t 2 >nul
)
:done
echo LOOP_DONE>> loop.txt
