@echo off
chcp 65001 >nul
rem build.cmd                 the empty build (asks for a proxy on the first run) -> Для_передачи\ClaudeProxy.exe
rem build.cmd preset <name>   a ready build described by presets\<name>.json, with the proxies inside
rem                           -> Для_передачи_готовая\<name>\ClaudeProxy.exe   (the VPN must be on: the proxies are checked)
rem Needs Python 3.10 with pystray, Pillow and customtkinter (PyInstaller itself is in .build-deps).
rem Every packed file is started with --selftest before it is copied; this file must keep CRLF line ends.
setlocal
set PY=%LOCALAPPDATA%\Programs\Python\Python310\python.exe
set PYTHONPATH=%~dp0.build-deps
set CHECK=%TEMP%\claudeproxy-selftest.json
cd /d "%~dp0src"
"%PY%" -c "import capstone" || exit /b 1
"%PY%" -m unittest discover -s tests || exit /b 1
pwsh -NoProfile -File tests\agy_proxy_test.ps1 -Python "%PY%" || exit /b 1
if /i "%~1"=="preset" goto preset

"%PY%" -m PyInstaller --noconfirm --clean ClaudeProxy.spec || exit /b 1
call :selftest dist\ClaudeProxy.exe false || exit /b 1
copy /y dist\ClaudeProxy.exe "%~dp0Для_передачи\ClaudeProxy.exe"
exit /b 0

:preset
if "%~2"=="" (
  echo usage: build.cmd preset ^<name^>   ^(presets\^<name^>.json^)
  exit /b 1
)
"%PY%" make_preset.py %2 %3 || exit /b 1
set CP_PRESET=1
"%PY%" -m PyInstaller --noconfirm --clean --distpath dist_preset --workpath build_preset ClaudeProxy.spec
set BUILD_ERROR=%errorlevel%
del /q preset.dat
if not "%BUILD_ERROR%"=="0" exit /b 1
call :selftest dist_preset\ClaudeProxy.exe true || exit /b 1
if not exist "%~dp0Для_передачи_готовая\%~2" mkdir "%~dp0Для_передачи_готовая\%~2"
copy /y dist_preset\ClaudeProxy.exe "%~dp0Для_передачи_готовая\%~2\ClaudeProxy.exe"
exit /b 0

rem :selftest <file> <true|false: must it carry the proxy data>
:selftest
del /q "%CHECK%" 2>nul
start "" /wait %1 --selftest "%CHECK%"
if not exist "%CHECK%" (
  echo SELFTEST FAILED: %1 did not start
  exit /b 1
)
type "%CHECK%"
echo.
findstr /c:"\"preset\": %2" "%CHECK%" >nul || (
  echo SELFTEST FAILED: %1 must have preset=%2
  exit /b 1
)
exit /b 0
