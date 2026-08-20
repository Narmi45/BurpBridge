@echo off
REM BurpBridge build script for Windows CMD — uses Burp's bundled JDK 26
setlocal

set JAVAC=C:\Users\Narmi45\AppData\Local\Programs\BurpSuite\jre\bin\javac.exe
set JAR=C:\Users\Narmi45\AppData\Local\Programs\BurpSuite\jre\bin\jar.exe
set MONTOYA_JAR=%~dp0extension\lib\montoya-api-2026.7.jar
set SRC_DIR=%~dp0extension\src
set OUT_DIR=%~dp0extension\build
set JAR_OUT=%~dp0extension\BurpBridge.jar

echo === BurpBridge Build ===

if exist "%OUT_DIR%" rd /s /q "%OUT_DIR%"
mkdir "%OUT_DIR%"

echo Compiling...
"%JAVAC%" --release 21 -cp "%MONTOYA_JAR%" -d "%OUT_DIR%" "%SRC_DIR%\burpbridge\BurpBridgeExtension.java"
if errorlevel 1 (
    echo Compilation FAILED
    exit /b 1
)
echo Compilation successful

echo Packaging JAR...
"%JAR%" cf "%JAR_OUT%" -C "%OUT_DIR%" .
echo JAR created: %JAR_OUT%
echo.
echo Load in Burp: Extensions ^> Installed ^> Add
echo   Extension type: Java
echo   Extension file: %JAR_OUT%
