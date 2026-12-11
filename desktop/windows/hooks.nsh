; Kavrix ships two synchronized binaries from the same Cargo package: the
; windowed desktop executable and the console CLI executable. Shortcuts and
; the finish action launch only the windowed executable directly. The CLI is
; installed beside it for explicit terminal use and is never used as a desktop
; launch shim.
;
; The Windows Restart Manager normally terminates processes that lock files.
; That behavior is unsafe for the CLI because a running `kavrix.exe` may be a
; managed credential-injection parent. Refuse installation instead of killing
; it; the user can retry after the command exits.
!macro AbortIfKavrixCliRunning
  !insertmacro RestartManager_StartSession $RestartManagerSession
  ${If} $RestartManagerSession != ""
    !insertmacro RestartManager_RegisterFile $RestartManagerSession "$INSTDIR\kavrix.exe"
    ${If} $0 = 0
      System::Call 'RSTRTMGR::RmGetList(p $RestartManagerSession, *i .r1, *i .r2, p 0, *i .r3) i .r0'
      ${If} $0 = ${ERROR_MORE_DATA}
        nsis_tauri_utils::StrReplace "$(appRunning)" "{{product_name}}" "Kavrix CLI"
        Pop $AppRunningMessage
        ${If} ${Silent}
          !insertmacro WriteErrorToConsole "$AppRunningMessage$\n"
        ${Else}
          MessageBox MB_OK|MB_ICONEXCLAMATION "$AppRunningMessage"
        ${EndIf}
        !insertmacro RestartManager_EndSession $RestartManagerSession
        Abort $AppRunningMessage
      ${EndIf}
    ${EndIf}
    !insertmacro RestartManager_EndSession $RestartManagerSession
  ${EndIf}
!macroend

!macro NSIS_HOOK_PREINSTALL
  !insertmacro AbortIfKavrixCliRunning
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  !insertmacro AbortIfKavrixCliRunning
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; Delete the synchronized CLI only after the desktop executable close check
  ; and primary uninstall steps. If the user cancels that close prompt, the CLI
  ; remains beside the still-installed desktop instead of being removed early.
  Delete "$INSTDIR\kavrix.exe"
  RMDir "$INSTDIR"
!macroend

!macro NSIS_HOOK_PREFINISHPAGE
  !undef MUI_FINISHPAGE_SHOWREADME_FUNCTION
  !define MUI_FINISHPAGE_SHOWREADME_FUNCTION CreateKavrixDesktopShortcut
  !undef MUI_FINISHPAGE_RUN_FUNCTION
  !define MUI_FINISHPAGE_RUN_FUNCTION RunKavrixDesktop

  Function RunKavrixDesktop
    nsis_tauri_utils::RunAsUser "$INSTDIR\${MAINBINARYNAME}.exe" ""
  FunctionEnd

  Function CreateKavrixDesktopShortcut
    ${If} $NoShortcutMode <> 1
      CreateShortcut "$DESKTOP\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
      !insertmacro SetLnkAppUserModelId "$DESKTOP\${PRODUCTNAME}.lnk"
    ${EndIf}
  FunctionEnd

  Function CreateKavrixStartMenuShortcut
    ${If} $NoShortcutMode <> 1
      !if "${STARTMENUFOLDER}" != ""
        CreateDirectory "$SMPROGRAMS\$AppStartMenuFolder"
        CreateShortcut "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
        !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\$AppStartMenuFolder\${PRODUCTNAME}.lnk"
      !else
        CreateShortcut "$SMPROGRAMS\${PRODUCTNAME}.lnk" "$INSTDIR\${MAINBINARYNAME}.exe"
        !insertmacro SetLnkAppUserModelId "$SMPROGRAMS\${PRODUCTNAME}.lnk"
      !endif
    ${EndIf}
  FunctionEnd
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; Copy the synchronized CLI only after the main executable process check and
  ; primary install steps. If the user cancels the desktop-process close prompt,
  ; this avoids replacing the CLI while leaving the prior desktop executable in
  ; place. NSIS is not transactional, so the pre-install in-use check remains
  ; the primary race/credential-injection guard.
  File "${TAURIDIR}\target\release\kavrix.exe"
  Call CreateKavrixStartMenuShortcut
  ${If} $PassiveMode = 1
  ${OrIf} ${Silent}
    Call CreateKavrixDesktopShortcut
  ${EndIf}
!macroend
