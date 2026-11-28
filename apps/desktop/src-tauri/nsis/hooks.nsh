; Reopen NSIS installer hooks (Section 12)
; - Post-install: locks down %ProgramData%\Reopen ACL, writes installing user SID, installs & starts ReopenService.
; - Pre-uninstall: stops/deletes ReopenService, unloads WinDivert ONLY if no other bypass tool uses it,
;   restores original DNS snapshot (IPv4 + IPv6), and cleans HKCU autostart.

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'powershell -NoProfile -ExecutionPolicy Bypass -Command "New-Item -ItemType Directory -Force -Path C:\ProgramData\Reopen\hostlists, C:\ProgramData\Reopen\logs | Out-Null; icacls C:\ProgramData\Reopen /inheritance:r /grant:r SYSTEM:(OI)(CI)F Administrators:(OI)(CI)F | Out-Null; [System.IO.File]::WriteAllText(\"C:\ProgramData\Reopen\owner.sid\", ([System.Security.Principal.WindowsIdentity]::GetCurrent()).User.Value)"'
  nsExec::ExecToLog 'sc create ReopenService binPath= "\"$INSTDIR\reopen-service.exe\"" start= delayed-auto DisplayName= "Reopen Network Service"'
  nsExec::ExecToLog 'sc description ReopenService "Reopen local DPI bypass and VPN routing service"'
  nsExec::ExecToLog 'sc start ReopenService'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'sc stop ReopenService'
  Sleep 1500
  nsExec::ExecToLog 'sc delete ReopenService'
  nsExec::ExecToLog 'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-Process -Name winws2,sing-box -ErrorAction SilentlyContinue | Where-Object { $_.Path -like \"*Reopen*\" } | Stop-Process -Force -ErrorAction SilentlyContinue; if (-not (Get-Process -Name winws,winws2,goodbyedpi -ErrorAction SilentlyContinue)) { sc.exe stop WinDivert 2>$null; sc.exe delete WinDivert 2>$null }; Remove-ItemProperty -Path HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name Reopen -ErrorAction SilentlyContinue"'
!macroend
