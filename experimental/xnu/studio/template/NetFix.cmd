@echo off
rem SPDX-License-Identifier: GPL-3.0-or-later
setlocal
cd /d "%~dp0" || exit /b 1
if exist "%ProgramFiles%\Android\Android Studio\jbr\bin\java.exe" set "JAVA_HOME=%ProgramFiles%\Android\Android Studio\jbr"
if not exist "%JAVA_HOME%\bin\java.exe" if exist "%STUDIO_JDK%\bin\java.exe" set "JAVA_HOME=%STUDIO_JDK%"
if not exist "%JAVA_HOME%\bin\java.exe" (
  echo Android Studio JBR not found. Set JAVA_HOME to the JDK 17 or 21 folder.
  exit /b 1
)
if not defined ANDROID_HOME if exist "%LOCALAPPDATA%\Android\Sdk\platform-tools" set "ANDROID_HOME=%LOCALAPPDATA%\Android\Sdk"
if /i "%~1"=="usb" (
  "%JAVA_HOME%\bin\java.exe" -Dfile.encoding=UTF-8 -jar "%~dp0tools\NetFix-USB.jar" --console
  if errorlevel 1 exit /b 1
  exit /b 0
)
if /i not "%~1"=="check" (
  echo Usage: NetFix.cmd check or NetFix.cmd usb
  exit /b 2
)
call gradlew.bat --console=plain :app:testDebugUnitTest :app:assembleDebug
exit /b %errorlevel%
