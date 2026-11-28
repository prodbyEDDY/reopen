@echo off
rem Runs ReopenService in the foreground (console mode, as Administrator) against dev resources.
rem Stop it with Ctrl+C in this window: child processes are killed and DNS is restored.
rem (If the window is closed instead, the next start restores DNS automatically.)
net session >nul 2>&1 || ( powershell -NoProfile -Command "Start-Process -Verb RunAs -FilePath '%~f0'" & exit /b )
for %%i in ("%~dp0..") do set "REOPEN_ROOT=%%~fi"
set "REOPEN_INSTALL_DIR=%REOPEN_ROOT%\resources\bin"
set "REOPEN_DATA_DIR=C:\ProgramData\Reopen-dev"
if not exist "%REOPEN_DATA_DIR%" mkdir "%REOPEN_DATA_DIR%"
for /f "tokens=2 delims=," %%s in ('whoami /user /fo csv /nh') do echo %%~s> "%REOPEN_DATA_DIR%\owner.sid"
if not exist "%REOPEN_ROOT%\target\release\reopen-service.exe" (
  echo Build first: cargo build --release -p reopen-service
  pause
  exit /b 1
)
echo ReopenService (dev). Data: %REOPEN_DATA_DIR%  Binaries: %REOPEN_INSTALL_DIR%
"%REOPEN_ROOT%\target\release\reopen-service.exe" --console
echo.
echo Service stopped.
pause
