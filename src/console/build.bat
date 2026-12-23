@echo off
rem Build x64dbg (including x64dbg-console / x32dbg-console).
rem Usage: build.bat [x64|x86]   (default x64). Output goes to bin\x64 or bin\x32.
setlocal
set ARCH=%1
if "%ARCH%"=="" set ARCH=x64
for %%i in ("%~dp0..\..") do set ROOT=%%~fi
set BUILD=%ROOT%\build-%ARCH%

rem Locate Visual Studio (vcvarsall also expects vswhere on PATH)
set "VSINSTALLER=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
set "PATH=%VSINSTALLER%;%PATH%"
set VSDIR=
vswhere.exe -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\x64dbg_vsdir.txt" 2>nul
set /p VSDIR=<"%TEMP%\x64dbg_vsdir.txt"
del "%TEMP%\x64dbg_vsdir.txt" >nul 2>&1
if "%VSDIR%"=="" (echo Visual Studio with C++ tools not found & exit /b 1)
call "%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat" %ARCH% >nul || exit /b 1

rem A build folder configured from another location (repo was moved) can't be reused.
if exist "%BUILD%\CMakeCache.txt" (
    findstr /i /c:"CMAKE_HOME_DIRECTORY:INTERNAL=%ROOT:\=/%" "%BUILD%\CMakeCache.txt" >nul || (
        echo Build folder was configured for a different source location, recreating it...
        rmdir /s /q "%BUILD%"
    )
)

cd /d "%ROOT%"
cmake -B "%BUILD%" -G Ninja -DCMAKE_BUILD_TYPE=Release || exit /b 1
cmake --build "%BUILD%" || exit /b 1
echo.
echo Build finished. Console: bin\%ARCH:x86=x32%\%ARCH:x86=x32%dbg-console.exe
