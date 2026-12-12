@echo off
setlocal
set OUT=%~dp0..\..\..\build\packer
if not exist "%OUT%" mkdir "%OUT%"
gcc -O2 -o "%OUT%\stub.exe" "%~dp0stub.c"
if errorlevel 1 exit /b 1
echo built %OUT%\stub.exe
