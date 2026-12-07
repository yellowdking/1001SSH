import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from '../../wailsApi'
import { errMsg } from '../utils/errors'
import { useLockSlice } from '../../features/lock/useLockSlice'
import { useHostsSlice } from '../../features/hosts/useHostsSlice'
import { useKeysSlice } from '../../features/keys/useKeysSlice'
import { useToolsSlice } from '../../features/tools/useToolsSlice'
import { useSftpSlice } from '../../features/sftp/useSftpSlice'
import { useTerminalSlice } from '../../features/terminal/useTerminalSlice'
import { DEFAULT_SETTINGS, sameSettings, useSettingsSlice } from '../../features/settings/useSettingsSlice'
import type { Toast } from './sliceContext'

/** Composes the per-feature state slices and owns cross-slice loading / lock purge. */
export function useAppData(showToast: Toast) {
  const mountedRef = useRef(true)
  const loadSeqRef = useRef(0)
  const [initialLoaded, setInitialLoaded] = useState(false)

  const lock = useLockSlice()
  const { lockState, setLockState, setSecurityInfo, setAppVersion, lockedRef } = lock
  lockedRef.current = Boolean(lockState?.locked)
  const ctx = { mountedRef, lockedRef, showToast }

  const hosts = useHostsSlice(ctx)
  const keys = useKeysSlice(ctx)
  const tools = useToolsSlice(ctx)
  const sftp = useSftpSlice()
  const settingsSlice = useSettingsSlice(ctx, initialLoaded, Boolean(lockState?.locked))
  const { setSftpOpenBySession } = sftp
  const markSftpReady = useCallback(
    (id: string) => setSftpOpenBySession((prev) => ({ ...prev, [id]: prev[id] ?? true })),
    [setSftpOpenBySession]
  )
  const term = useTerminalSlice(ctx, settingsSlice.settings.autoOpenSftp, markSftpReady)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      loadSeqRef.current++
    }
  }, [])

  const { resetServers } = hosts
  const { resetKeys } = keys
  const { resetTools } = tools
  const { resetSftp } = sftp
  const { resetSessions } = term
  const purgeLockedWorkspaceState = useCallback(() => {
    lockedRef.current = true
    loadSeqRef.current++
    resetSessions()
    setInitialLoaded(false)
    resetSftp()
    resetServers()
    resetKeys()
    resetTools()
  }, [lockedRef, resetSessions, resetSftp, resetServers, resetKeys, resetTools])

  useEffect(() => {
    if (lockState?.locked) purgeLockedWorkspaceState()
  }, [lockState?.locked, purgeLockedWorkspaceState])

  const { setServers } = hosts
  const { setSshKeys } = keys
  const { setShortcuts, setHistory } = tools
  const { setSettings } = settingsSlice
  const loadAll = useCallback(async () => {
    const seq = ++loadSeqRef.current
    try {
      const [lk, ver] = await Promise.all([
        api.getVaultLockState().catch(() => null),
        api.getAppVersion().catch(() => ''),
      ])
      if (!mountedRef.current || seq !== loadSeqRef.current) return
      if (ver) setAppVersion(ver)
      if (lk) {
        lockedRef.current = lk.locked
        setLockState(lk)
        if (lk.locked) {
          purgeLockedWorkspaceState()
          return
        }
      }
      const [srvs, ks, scs, hist, cfg, sec] = await Promise.all([
        api.listServers(),
        api.listSSHKeys(),
        api.listShortcuts(),
        api.listCommandHistory('', 400),
        api.getSettings(),
        api.getVaultSecurityInfo(),
      ])
      if (!mountedRef.current || lockedRef.current || seq !== loadSeqRef.current) return
      setServers(srvs || [])
      setSshKeys(ks || [])
      setShortcuts(scs || [])
      setHistory(hist || [])
      if (cfg) {
        const merged = { ...DEFAULT_SETTINGS, ...cfg }
        setSettings((prev) => (sameSettings(prev, merged) ? prev : merged))
      }
      if (sec) setSecurityInfo(sec)
      setInitialLoaded(true)
    } catch (err) {
      if (mountedRef.current && !lockedRef.current && seq === loadSeqRef.current) {
        showToast(`加载配置失败: ${errMsg(err)}`, 'error')
      }
    }
  }, [purgeLockedWorkspaceState, showToast, lockedRef, setAppVersion, setLockState, setServers, setSshKeys, setShortcuts, setHistory, setSettings, setSecurityInfo])

  useEffect(() => { void loadAll() }, [loadAll])

  return {
    servers: hosts.servers,
    latencies: hosts.latencies,
    probingLatency: hosts.probingLatency,
    probeServersLatency: hosts.probeServersLatency,
    sshKeys: keys.sshKeys,
    shortcuts: tools.shortcuts,
    setShortcuts: tools.setShortcuts,
    history: tools.history,
    settings: settingsSlice.settings,
    setSettings: settingsSlice.setSettings,
    securityInfo: lock.securityInfo,
    lockState: lock.lockState,
    appVersion: lock.appVersion,
    updateInfo: settingsSlice.updateInfo,
    setUpdateInfo: settingsSlice.setUpdateInfo,
    sessions: term.sessions,
    setSessions: term.setSessions,
    closedSessionIdsRef: term.closedSessionIdsRef,
    activeSessionId: term.activeSessionId,
    setActiveSessionId: term.setActiveSessionId,
    sftpOpenBySession: sftp.sftpOpenBySession,
    setSftpOpenBySession: sftp.setSftpOpenBySession,
    loadAll,
    reloadServers: hosts.reloadServers,
    reloadKeys: keys.reloadKeys,
    reloadShortcuts: tools.reloadShortcuts,
    reloadHistory: tools.reloadHistory,
  }
}