@echo off
rem SPDX-License-Identifier: GPL-3.0-or-later
setlocal
set "JBR=%ProgramFiles%\Android\Android Studio\jbr\bin\java.exe"
if not exist "%JBR%" if defined STUDIO_JDK set "JBR=%STUDIO_JDK%\bin\java.exe"
if not exist "%JBR%" if defined JAVA_HOME set "JBR=%JAVA_HOME%\bin\java.exe"
if not exist "%JBR%" (
  echo Android Studio Java runtime not found. Use JAVA_HOME or STUDIO_JDK.
  pause
  exit /b 1
)
"%JBR%" -jar "%~dp0NetFix-USB.jar"
if errorlevel 1 pause
