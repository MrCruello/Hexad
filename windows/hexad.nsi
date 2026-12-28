; Installs for the current user only, so it needs no administrator rights.
Unicode true
SetCompressor /SOLID lzma
!include MUI2.nsh
!define KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Hexad"

Name "Hexad"
OutFile "${OUT}"
InstallDir "$LOCALAPPDATA\Programs\Hexad"
InstallDirRegKey HKCU "Software\Hexad" "InstallDir"
RequestExecutionLevel user
VIProductVersion "${VERSION}.0"
VIAddVersionKey ProductName "Hexad"
VIAddVersionKey FileDescription "Hexad installer"
VIAddVersionKey FileVersion "${VERSION}"
VIAddVersionKey LegalCopyright ""

!define MUI_ICON "${STAGE}\hexad.ico"
!define MUI_UNICON "${STAGE}\hexad.ico"
!define MUI_FINISHPAGE_RUN "$INSTDIR\Hexad.exe"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

!macro OpenWith ext
  WriteRegStr HKCU "Software\Classes\${ext}\OpenWithProgids" "Hexad.File" ""
!macroend
!macro NoOpenWith ext
  DeleteRegValue HKCU "Software\Classes\${ext}\OpenWithProgids" "Hexad.File"
!macroend

Section "Hexad" Main
  SectionIn RO
  ; An update replaces the old runtime completely. If Hexad is running, its files are locked.
  ClearErrors
  IfFileExists "$INSTDIR\Hexad.exe" 0 fresh
    RMDir /r "$INSTDIR\runtime"
    IfFileExists "$INSTDIR\runtime\*.*" 0 fresh
      MessageBox MB_ICONSTOP "Close Hexad first, then run the installer again." /SD IDOK
      Abort
  fresh:
  SetOutPath "$INSTDIR"
  File "${STAGE}\Hexad.exe"
  File "${STAGE}\hexad-cli.exe"
  File "${STAGE}\hexad.ico"
  File "${STAGE}\README.txt"
  File /r "${STAGE}\app"
  File /r "${STAGE}\runtime"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\Hexad.lnk" "$INSTDIR\Hexad.exe" "" "$INSTDIR\hexad.ico"
  WriteRegStr HKCU "Software\Hexad" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\Classes\Hexad.File" "" "OpenPGP file"
  WriteRegStr HKCU "Software\Classes\Hexad.File\DefaultIcon" "" "$INSTDIR\hexad.ico"
  WriteRegStr HKCU "Software\Classes\Hexad.File\shell\open\command" "" '"$INSTDIR\Hexad.exe" "%1"'
  !insertmacro OpenWith ".pgp"
  !insertmacro OpenWith ".gpg"
  !insertmacro OpenWith ".asc"
  !insertmacro OpenWith ".sig"
  WriteRegStr HKCU "${KEY}" "DisplayName" "Hexad"
  WriteRegStr HKCU "${KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${KEY}" "DisplayIcon" "$INSTDIR\hexad.ico"
  WriteRegStr HKCU "${KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "${KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKCU "${KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${KEY}" "NoRepair" 1
SectionEnd

Section "Desktop shortcut" Desktop
  CreateShortcut "$DESKTOP\Hexad.lnk" "$INSTDIR\Hexad.exe" "" "$INSTDIR\hexad.ico"
SectionEnd

; Removes only what was installed. Keys stay in %APPDATA%\Hexad.
Section Uninstall
  RMDir /r "$INSTDIR\runtime"
  Delete "$INSTDIR\app\hexad.jar"
  RMDir "$INSTDIR\app"
  Delete "$INSTDIR\Hexad.exe"
  Delete "$INSTDIR\hexad-cli.exe"
  Delete "$INSTDIR\hexad.ico"
  Delete "$INSTDIR\README.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Hexad.lnk"
  Delete "$DESKTOP\Hexad.lnk"
  !insertmacro NoOpenWith ".pgp"
  !insertmacro NoOpenWith ".gpg"
  !insertmacro NoOpenWith ".asc"
  !insertmacro NoOpenWith ".sig"
  DeleteRegKey HKCU "Software\Classes\Hexad.File"
  DeleteRegKey HKCU "Software\Hexad"
  DeleteRegKey HKCU "${KEY}"
  MessageBox MB_ICONINFORMATION "Hexad was removed. Your keys are still in $APPDATA\Hexad." /SD IDOK
SectionEnd
