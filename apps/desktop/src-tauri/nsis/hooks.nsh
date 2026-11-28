; Reopen NSIS installer hooks (Section 12).
; All service work is done by reopen-service.exe itself (see crates/reopen-service/src/setup.rs):
;   --stop       stop the running service before files are replaced (upgrade)
;   --install    data dir + ACL (well-known SIDs, works on localized Windows), owner SID,
;                create/update ReopenService (delayed auto start, restart on failure), start it
;   --uninstall  stop (the service restores DNS and kills its children), delete the service,
;                unload WinDivert if no other bypass tool uses it, remove %ProgramData%\Reopen

!macro NSIS_HOOK_PREINSTALL
  IfFileExists "$INSTDIR\reopen-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\reopen-service.exe" --stop'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\reopen-service.exe" --install'
  Pop $0
  StrCmp $0 "0" +2 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "Reopen: the background service could not be started. Open Reopen and press Repair, or reinstall."
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  IfFileExists "$INSTDIR\reopen-service.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\reopen-service.exe" --uninstall'
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Reopen"
!macroend
