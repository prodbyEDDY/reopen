; Reopen NSIS installer hooks (Section 12). Keep this file in UTF-8 with BOM: it has Russian text.
; All service work is done by reopen-service.exe itself (see crates/reopen-service/src/setup.rs):
;   --stop       stop the running service and unload the driver, so that files can be replaced
;   --install    data dir + ACL (well-known SIDs, works on localized Windows), owner SID,
;                create/update ReopenService (auto start, restart on failure), start it
;   --uninstall  stop (the service restores DNS and kills its children), delete the service,
;                unload WinDivert if no other bypass tool uses it; settings stay
;   --purge      with --uninstall: remove the settings in %ProgramData%\Reopen too

!define REOPEN_SERVICE_EXE "${__FILEDIR__}\..\..\..\..\target\release\reopen-service.exe"

!macro REOPEN_COPY_SETTING FROM TO NAME
  IfFileExists "${FROM}\${NAME}" 0 +2
    CopyFiles /SILENT "${FROM}\${NAME}" "${TO}"
!macroend

; Settings, found strategies, VPN data (encrypted) and the user who may control the service.
!macro REOPEN_COPY_SETTINGS FROM TO
  CreateDirectory "${TO}"
  !insertmacro REOPEN_COPY_SETTING "${FROM}" "${TO}" "state.json"
  !insertmacro REOPEN_COPY_SETTING "${FROM}" "${TO}" "vault.bin"
  !insertmacro REOPEN_COPY_SETTING "${FROM}" "${TO}" "owner.sid"
!macroend

; The page "already installed" offers to remove the old version first, and the uninstaller of
; 0.2.0 and older removes the settings with it. So they are put aside before the first page.
!define MUI_CUSTOMFUNCTION_GUIINIT ReopenKeepSettings
Function ReopenKeepSettings
  Push $0
  ReadEnvStr $0 "ProgramData"
  IfFileExists "$0\Reopen\state.json" 0 done
    InitPluginsDir
    !insertmacro REOPEN_COPY_SETTINGS "$0\Reopen" "$PLUGINSDIR\reopen-settings"
  done:
  Pop $0
FunctionEnd

; The installer asks for a language when none is saved, also when the app has started it for an
; update (/P): the first installation may have been a silent one, or done by another account.
; In that case the language of Windows is used without a question.
!macroundef MUI_LANGDLL_DISPLAY
!macro MUI_LANGDLL_DISPLAY
  !insertmacro MUI_LANGDLL_VARIABLES
  ReadRegStr $mui.LangDLL.RegistryLanguage "${MUI_LANGDLL_REGISTRY_ROOT}" "${MUI_LANGDLL_REGISTRY_KEY}" "${MUI_LANGDLL_REGISTRY_VALUENAME}"
  ${If} $mui.LangDLL.RegistryLanguage != ""
    StrCpy $LANGUAGE $mui.LangDLL.RegistryLanguage
  ${ElseIfNot} ${Silent}
  ${AndIf} $PassiveMode <> 1
    LangDLL::LangDialog "Reopen" "Выберите язык · Select a language" AC ${MUI_LANGDLL_LANGUAGES_CP} ""
    Pop $LANGUAGE
    ${If} $LANGUAGE == "cancel"
      Abort
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  ReadEnvStr $0 "ProgramData"
  ; This key is gone if the user has ticked "delete the application data".
  ReadRegStr $1 SHCTX "${MANUPRODUCTKEY}" ""
  ${If} $1 != ""
  ${AndIf} ${FileExists} "$PLUGINSDIR\reopen-settings\state.json"
  ${AndIfNot} ${FileExists} "$0\Reopen\state.json"
    !insertmacro REOPEN_COPY_SETTINGS "$PLUGINSDIR\reopen-settings" "$0\Reopen"
  ${EndIf}

  ; The new program stops the old service: it knows how to free the driver file and what to do
  ; when the service hangs.
  InitPluginsDir
  File "/oname=$PLUGINSDIR\reopen-setup.exe" "${REOPEN_SERVICE_EXE}"
  nsExec::ExecToLog '"$PLUGINSDIR\reopen-setup.exe" --stop'
  Pop $0
!macroend

!macro NSIS_HOOK_POSTINSTALL
  nsExec::ExecToLog '"$INSTDIR\reopen-service.exe" --install'
  Pop $0
  ${If} $0 != "0"
    ${If} $LANGUAGE = 1049
      MessageBox MB_ICONEXCLAMATION|MB_OK "Фоновая служба Reopen не запустилась. Откройте Reopen и нажмите «Починить». Если не поможет, перезагрузите компьютер и установите Reopen ещё раз." /SD IDOK
    ${Else}
      MessageBox MB_ICONEXCLAMATION|MB_OK "The background service of Reopen did not start. Open Reopen and press Repair. If that does not help, restart the computer and install Reopen again." /SD IDOK
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ${If} ${FileExists} "$INSTDIR\reopen-service.exe"
    StrCpy $0 ""
    ${If} $DeleteAppDataCheckboxState = 1
    ${AndIf} $UpdateMode <> 1
      StrCpy $0 " --purge"
    ${EndIf}
    nsExec::ExecToLog '"$INSTDIR\reopen-service.exe" --uninstall$0'
    Pop $0
  ${EndIf}
!macroend
