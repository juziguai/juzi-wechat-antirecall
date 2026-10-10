@echo off
rem Juzi WeChat AntiRecall v1.1 launcher
rem Keep this file ASCII-only with CRLF endings - mixed encodings garble cmd parsing.
rem Start with a VISIBLE console on purpose: hidden-window launches trigger AV false positives.
title Juzi WeChat AntiRecall v1.1
setlocal
set "PS1=%~dp0JuziWeChatAntiRecall.ps1"
if not exist "%PS1%" (
  echo [ERROR] JuziWeChatAntiRecall.ps1 not found in this folder.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -File "%PS1%"
if errorlevel 2 pause
endlocal
