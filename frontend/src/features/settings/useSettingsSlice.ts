import { useEffect, useState } from 'react'
import type { AppSettings, UpdateCheckResult } from '../../types'
import { api } from '../../wailsApi'
import { DEFAULT_TERMINAL_FONT } from '../terminal/terminalTheme'
import { applyDomSkin, normalizeSkinId, readStoredSkinId } from '../../shared/theme/skins'
import type { SliceContext } from '../../shared/hooks/sliceContext'

export function sameSettings(a: AppSettings, b: AppSettings): boolean {
  const keys = Object.keys(a) as Array<keyof AppSettings>
  if (keys.length !== Object.keys(b).length) return false
  for (const k of keys) {
    if (a[k] !== b[k]) return false
  }
  return true
}

export const DEFAULT_SETTINGS: AppSettings = {
  theme: 'jade_ice',
  autocompleteEnabled: true,
  autocompleteFromHistory: true,
  autoOpenSftp: true,
  terminalFontFamily: DEFAULT_TERMINAL_FONT,
  terminalFontSize: 14,
  scrollbackLines: 8000,
  autoLockMinutes: 0,
  closeToTray: true,
  defaultKeepAliveSeconds: 30,
  maxHistoryEntries: 2000,
  recordCommands: true,
  monitorBarEnabled: true,
  sftpFollowTerminal: true,
  pasteGuardEnabled: true,
  keywordHighlightEnabled: true,
  autoSwitchEnglishIme: true,
  checkUpdatesOnStartup: true,
  syncRelayUrl: '',
  appProxyEnabled: false,
  appProxyType: 'http',
  appProxyHost: '',
  appProxyPort: 0,
  appProxyUsername: '',
  appProxyPassword: '',
}

export function useSettingsSlice(
  { mountedRef, lockedRef }: SliceContext,
  initialLoaded: boolean,
  locked: boolean
) {
  const [settings, setSettings] = useState<AppSettings>(() => ({
    ...DEFAULT_SETTINGS,
    theme: readStoredSkinId(),
  }))
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null)

  useEffect(() => {
    applyDomSkin(normalizeSkinId(settings.theme))
  }, [settings.theme])

  useEffect(() => {
    if (!initialLoaded || !settings.checkUpdatesOnStartup || locked) return
    let cancelled = false
    const t = setTimeout(() => {
      void api
        .checkForUpdates()
        .then((res) => {
          if (!cancelled && mountedRef.current && !lockedRef.current && res) setUpdateInfo(res)
        })
        .catch(() => {})
    }, 2500)
    return () => {
      cancelled = true
      clearTimeout(t)
    }
  }, [initialLoaded, settings.checkUpdatesOnStartup, locked, mountedRef, lockedRef])

  return { settings, setSettings, updateInfo, setUpdateInfo }
}
