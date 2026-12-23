@echo off
setlocal
set "DISKLENS_PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "DISKLENS_PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%DISKLENS_PS%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0DiskLens.ps1" -Path "%USERPROFILE%" %*
if errorlevel 1 (
  echo.
  echo Disk Lens could not finish. Read the error above.
  pause
)
endlocal
