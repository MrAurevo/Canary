:: Copyright (C) 2026 Mr-Aurevo-X
:: SPDX-License-Identifier: GPL-3.0-or-later

@echo off
REM Runs the release build if it exists, otherwise the dev mode (tauri dev).
cd /d "%~dp0"
if exist "%~dp0src-tauri\target\release\canary.exe" (
  start "" /D "%~dp0" "%~dp0src-tauri\target\release\canary.exe"
  exit /b 0
)
if not exist "node_modules\@tauri-apps\cli\" (
  call npm ci || exit /b 1
)
call npm run desktop
