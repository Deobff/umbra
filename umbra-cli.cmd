@echo off
setlocal
set "ROOT=%~dp0"
if not exist "%ROOT%dist\umbra.jar" (
  echo Umbra is not built yet.
  echo Run:  "%ROOT%build.cmd" -Task dist
  exit /b 1
)
java -jar "%ROOT%dist\umbra.jar" %*
exit /b %ERRORLEVEL%
