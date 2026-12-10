@echo off
setlocal EnableExtensions EnableDelayedExpansion

set "HERE=%~dp0"
set "REPO=%GITHUB_WORKSPACE%"

if defined REPO if not exist "%REPO%" set "REPO="

if not defined REPO (
    for /f "delims=" %%i in ('git -C "%HERE%" rev-parse --show-toplevel 2^>nul') do set "REPO=%%i"
)

if not defined REPO (
    for %%i in ("%HERE%..\..") do set "REPO=%%~fi"
)

if not exist "%HERE%bin\x86" md "%HERE%bin\x86" || exit /b 1
if not exist "%HERE%obj\build" md "%HERE%obj\build" || exit /b 1

rem Resolved through vswhere, an unrelated cl on PATH would otherwise win.
call :find_vsdevcmd
if errorlevel 1 (
    echo error: MSVC not found. Install the Visual Studio C++ build tools. 1>&2
    exit /b 1
)

call :build amd64 "%HERE%bin" x64 || exit /b 1
call :build x86 "%HERE%bin\x86" x86 || exit /b 1

echo Deploying brovmf.dll:

for /f "delims=" %%E in ('dir /s /b /a-d "%REPO%\Brovan\bin\Brovan.exe" 2^>nul') do call :deploy "%%~dpEVirtualFS"

exit /b 0

:build
setlocal
set "VSCMD_VER="
call "%VSDEVCMD%" -arch=%1 -host_arch=amd64 >nul
if errorlevel 1 exit /b 1
cl /nologo /O2 /MT /LD /W4 /EHsc "%HERE%brovmf.cpp" /Fo"%HERE%obj\build\brovmf_%3.obj" /Fe"%~2\brovmf.dll" /link /DEF:"%HERE%brovmf.def" /IMPLIB:"%HERE%obj\build\brovmf_%3.lib" mfplat.lib ole32.lib uuid.lib kernel32.lib
if errorlevel 1 exit /b 1
endlocal
exit /b 0

:find_vsdevcmd
set "VSDEVCMD="
set "VSWHERE="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSWHERE if exist "%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"
if not defined VSWHERE exit /b 1
for /f "usebackq delims=" %%Q in (`"%VSWHERE%" -latest -products * -find Common7\Tools\VsDevCmd.bat 2^>nul`) do set "VSDEVCMD=%%Q"
if not defined VSDEVCMD exit /b 1
if not exist "%VSDEVCMD%" exit /b 1
exit /b 0

:deploy
for %%D in (System32 SysWOW64) do (
    if not exist "%~1\C\Windows\%%D" md "%~1\C\Windows\%%D" || exit /b 1
)
copy /Y "%HERE%bin\brovmf.dll" "%~1\C\Windows\System32\brovmf.dll" >nul || exit /b 1
copy /Y "%HERE%bin\x86\brovmf.dll" "%~1\C\Windows\SysWOW64\brovmf.dll" >nul || exit /b 1
echo   deployed -^> %~1\C\Windows\System32 and SysWOW64
exit /b 0
