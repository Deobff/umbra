@echo off
setlocal
set OUT=%~dp0..\..\..\build\pguard
if not exist "%OUT%" mkdir "%OUT%"
gcc -O2 -shared -o "%OUT%\pguard.dll" "%~dp0pguard.c" -lpsapi
if errorlevel 1 exit /b 1
gcc -O2 -o "%OUT%\inject.exe" "%~dp0inject.c"
if errorlevel 1 exit /b 1
echo built %OUT%\pguard.dll and inject.exe
