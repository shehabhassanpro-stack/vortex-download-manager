; Vortex Download Manager — Per-User NSIS Native Messaging Hooks (P1-T37 / P2-T12 / C5-016)
; Registers com.vortex.bridge in HKCU (zero Admin UAC!) for Brave, Chrome, Edge, and Firefox,
; and removes both HKCU keys and any runtime-repaired manifests cleanly on uninstall.

!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.vortex.bridge" "" "$INSTDIR\com.vortex.bridge.json"
  WriteRegStr HKCU "Software\Google\Chrome\NativeMessagingHosts\com.vortex.bridge" "" "$INSTDIR\com.vortex.bridge.json"
  WriteRegStr HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.vortex.bridge" "" "$INSTDIR\com.vortex.bridge.json"
  WriteRegStr HKCU "Software\Mozilla\NativeMessagingHosts\com.vortex.bridge" "" "$INSTDIR\com.vortex.bridge.firefox.json"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegKey HKCU "Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\com.vortex.bridge"
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\com.vortex.bridge"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\com.vortex.bridge"
  DeleteRegKey HKCU "Software\Mozilla\NativeMessagingHosts\com.vortex.bridge"
  Delete "$LOCALAPPDATA\Vortex\manifests\com.vortex.bridge.json"
  Delete "$LOCALAPPDATA\Vortex\manifests\com.vortex.bridge.firefox.json"
  RMDir "$LOCALAPPDATA\Vortex\manifests"
!macroend
