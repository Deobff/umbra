@echo off
setlocal
if "%JAVA_HOME%"=="" (
  echo JAVA_HOME is required
  exit /b 2
)
set ROOT=%~dp0..\..\..
set OUT=%ROOT%\build\ump
if not exist "%OUT%" mkdir "%OUT%"
gcc -O2 -o "%OUT%\ump.exe" "%~dp0ump_runtime.c" "%~dp0ump_vm.c" "%~dp0ump_launcher.c" -I "%JAVA_HOME%\include" -I "%JAVA_HOME%\include\win32"
if errorlevel 1 exit /b 1
gcc -O2 -shared -o "%OUT%\ump_agent.dll" "%~dp0ump_agent.c" -I "%JAVA_HOME%\include" -I "%JAVA_HOME%\include\win32"
if errorlevel 1 exit /b 1
echo built %OUT%\ump.exe
