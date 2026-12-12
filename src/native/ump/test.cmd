@echo off
setlocal
if "%JAVA_HOME%"=="" (
  echo JAVA_HOME is required
  exit /b 2
)
set ROOT=%~dp0..\..\..
set LIB=%ROOT%\lib
set CP=%ROOT%\build\classes;%LIB%\asm-9.11.jar;%LIB%\asm-tree-9.11.jar;%LIB%\asm-commons-9.11.jar
if not exist "%ROOT%\build\ump\classes" mkdir "%ROOT%\build\ump\classes"
javac -d "%ROOT%\build\ump\classes" "%~dp0test\HelloWorld.java" "%~dp0test\FeatureTest.java" "%~dp0test\CatchTest.java" "%~dp0test\LoopTest.java" "%~dp0test\VirtTest.java" "%~dp0test\RefArrayTest.java" "%~dp0test\MultiTest.java" "%~dp0test\NodeTest.java"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\HelloWorld.class" "%ROOT%\build\ump\hello.ump"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\FeatureTest.class" "%ROOT%\build\ump\feature.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\hello.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\feature.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\CatchTest.class" "%ROOT%\build\ump\catch.ump"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\LoopTest.class" "%ROOT%\build\ump\loop.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\loop.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\VirtTest.class" "%ROOT%\build\ump\virt.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\virt.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\RefArrayTest.class" "%ROOT%\build\ump\refarray.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\refarray.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\Base.class" "%ROOT%\build\ump\classes\Derived.class" "%ROOT%\build\ump\classes\MultiTest.class" "%ROOT%\build\ump\multi.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\multi.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
if errorlevel 1 exit /b 1
java -cp "%CP%" io.umbra.ump.Umpc "%ROOT%\build\ump\classes\NodeTest.class" "%ROOT%\build\ump\node.ump"
if errorlevel 1 exit /b 1
"%ROOT%\build\ump\ump.exe" "%ROOT%\build\ump\node.ump" --agent "%ROOT%\build\ump\ump_agent.dll"
