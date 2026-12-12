@echo off
setlocal
set "ROOT=%~dp0"

set "ENGINE="
if exist "%ROOT%dist\umbra.jar" set "ENGINE=%ROOT%dist\umbra.jar"
if not defined ENGINE if exist "%ROOT%umbra.jar" set "ENGINE=%ROOT%umbra.jar"
if not defined ENGINE (
  echo Umbra is not built yet.
  echo Run:  "%ROOT%build.cmd" -Task dist
  pause
  exit /b 1
)

set "FXJAR="
if exist "%ROOT%umbra-gui-fx.jar" set "FXJAR=%ROOT%umbra-gui-fx.jar"
if not defined FXJAR if exist "%ROOT%dist\umbra-gui-fx.jar" set "FXJAR=%ROOT%dist\umbra-gui-fx.jar"
if not defined FXJAR if exist "%ROOT%gui-fx\umbra-gui-fx.jar" set "FXJAR=%ROOT%gui-fx\umbra-gui-fx.jar"

if defined FXJAR if "%JFX_JAVA_HOME%"=="" (
  for %%D in (
    "%USERPROFILE%\.jdks\corretto-1.8.0_462"
    "C:\Program Files\Java\jdk1.8.0_261"
    "C:\Program Files\Java\jre1.8.0_471"
  ) do (
    if exist "%%~D\jre\lib\ext\jfxrt.jar" set JFX_JAVA_HOME=%%~D
  )
)

if defined FXJAR if defined JFX_JAVA_HOME (
  if defined UMBRA_LAUNCH_DRYRUN (
    echo "%JFX_JAVA_HOME%\bin\javaw.exe" -cp "%FXJAR%;%ENGINE%" io.umbra.guifx.FxGui --jar "%ENGINE%"
    endlocal
    exit /b 0
  )
  start "" "%JFX_JAVA_HOME%\bin\javaw.exe" -cp "%FXJAR%;%ENGINE%" io.umbra.guifx.FxGui --jar "%ENGINE%"
  endlocal
  exit /b 0
)

if defined UMBRA_LAUNCH_DRYRUN (
  echo javaw -jar "%ENGINE%"
  endlocal
  exit /b 0
)
start "" javaw -jar "%ENGINE%"
endlocal
exit /b 0
