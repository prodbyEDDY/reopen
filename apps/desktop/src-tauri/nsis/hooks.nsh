; Reopen NSIS installer hooks — installs and removes ReopenService cleanly (Section 12)
!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog 'sc create ReopenService binPath= "\"$INSTDIR\reopen-service.exe\"" start= delayed-auto DisplayName= "Reopen Network Service"'
  nsExec::ExecToLog 'sc description ReopenService "Reopen local DPI bypass and VPN routing service"'
  nsExec::ExecToLog 'sc start ReopenService'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  nsExec::ExecToLog 'sc stop ReopenService'
  Sleep 1500
  nsExec::ExecToLog 'sc delete ReopenService'
!macroend
