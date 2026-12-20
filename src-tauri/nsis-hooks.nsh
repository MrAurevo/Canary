; SPDX-License-Identifier: GPL-3.0-or-later
; Copyright (C) 2026 Mr-Aurevo-X
; Before uninstalling: stop Canary and remove the bait files it planted
; (a bait file the user changed since is kept).
!macro NSIS_HOOK_PREUNINSTALL
  ExecWait '"$INSTDIR\canary.exe" --cleanup'
!macroend
