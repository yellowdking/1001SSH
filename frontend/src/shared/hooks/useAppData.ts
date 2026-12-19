import { useCallback, useEffect, useRef, useState } from 'react'
import type { TunnelView, VaultLockState } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../utils/errors'
import { useLockSlice } from '../../features/lock/useLockSlice'
import { useHostsSlice } from '../../features/hosts/useHostsSlice'
import { useKeysSlice } from '../../features/keys/useKeysSlice'
import { useToolsSlice } from '../../features/tools/useToolsSlice'
import { useSftpSlice } from '../../features/sftp/useSftpSlice'
import { useTerminalSlice } from '../../features/terminal/useTerminalSlice'
import { upsertTunnelView } from '../../features/tunnels/useTunnelsSlice'
import { DEFAULT_SETTINGS, useSettingsSlice } from '../../features/settings/useSettingsSlice'
import { normalizeSkinId, readStoredSkinId } from '../theme/skins'
import type { Toast } from './sliceContext'

/** Composes the per-feature state slices and owns cross-slice loading / lock purge. */
export function useAppData(showToast: Toast) {
  const mountedRef = useRef(true)
  const loadSeqRef = useRef(0)
  const [initialLoaded, setInitialLoaded] = useState(false)
  const [settingsReloadSeq, setSettingsReloadSeq] = useState(0)
  const [tunnels, setTunnels] = useState<TunnelView[]>([])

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
  const { setSettings, setUpdateInfo } = settingsSlice
  const purgeLockedWorkspaceState = useCallback((preserveSessions = false) => {
    lockedRef.current = true
    loadSeqRef.current++
    if (!preserveSessions) {
      resetSessions()
      resetSftp()
    }
    setInitialLoaded(false)
    resetServers()
    resetKeys()
    resetTools()
    setTunnels([])
    setSecurityInfo(null)
    setSettings({ ...DEFAULT_SETTINGS, theme: readStoredSkinId() })
    setUpdateInfo(null)
  }, [lockedRef, resetSessions, resetSftp, resetServers, resetKeys, resetTools, setSecurityInfo, setSettings, setUpdateInfo])

  useEffect(() => {
    if (lockState?.locked) purgeLockedWorkspaceState(Boolean(lockState.screenLocked))
  }, [lockState?.locked, lockState?.screenLocked, purgeLockedWorkspaceState])

  useEffect(() => {
    return api.onEvent<VaultLockState | boolean>('vault:locked', (payload) => {
      if (!mountedRef.current) return
      const preserveSessions = typeof payload === 'object' && payload !== null ? Boolean(payload.screenLocked) : false
      lockedRef.current = true
      setLockState((prev) =>
        prev
          ? { ...prev, locked: true, screenLocked: preserveSessions, hasPassword: true }
          : { locked: true, screenLocked: preserveSessions, hasPassword: true, vaultPath: '', schemaVersion: 7 }
      )
      purgeLockedWorkspaceState(preserveSessions)
    })
  }, [lockedRef, setLockState, purgeLockedWorkspaceState])

  useEffect(() => {
    const syncOnWake = () => {
      if (document.hidden) return
      void api.getVaultLockState().then((lk) => {
        if (!mountedRef.current || !lk) return
        if (lk.locked) {
          const preserveSessions = Boolean(lk.screenLocked)
          lockedRef.current = true
          setLockState(lk)
          purgeLockedWorkspaceState(preserveSessions)
        }
      }).catch(() => {})
    }
    window.addEventListener('focus', syncOnWake)
    document.addEventListener('visibilitychange', syncOnWake)
    return () => {
      window.removeEventListener('focus', syncOnWake)
      document.removeEventListener('visibilitychange', syncOnWake)
    }
  }, [lockedRef, setLockState, purgeLockedWorkspaceState])

  const reloadTunnels = useCallback(async () => {
    try {
      const list = await api.listTunnels('')
      if (!mountedRef.current || lockedRef.current) return
      setTunnels(list || [])
    } catch {
      /**/
    }
  }, [lockedRef])

  useEffect(() => {
    if (!initialLoaded || lockState?.locked) return
    return api.onEvent<TunnelView>('tunnel:status', (incoming) => {
      if (!mountedRef.current || lockedRef.current || !incoming?.id) return
      setTunnels((prev) => upsertTunnelView(prev, incoming))
    })
  }, [initialLoaded, lockState?.locked, lockedRef])

  const { setServers } = hosts
  const { setSshKeys } = keys
  const { setShortcuts, setHistory } = tools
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
        if (lk.locked) {
          setLockState(lk)
          purgeLockedWorkspaceState(Boolean(lk.screenLocked))
          return
        }
      }
      const [srvs, ks, scs, hist, cfg, sec, tuns] = await Promise.all([
        api.listServers(),
        api.listSSHKeys(),
        api.listShortcuts(),
        api.listCommandHistory('', 400),
        api.getSettings(),
        api.getVaultSecurityInfo(),
        api.listTunnels('').catch(() => [] as TunnelView[]),
      ])
      if (!mountedRef.current || lockedRef.current || seq !== loadSeqRef.current) return
      if (lk) setLockState(lk)
      setServers(srvs || [])
      setSshKeys(ks || [])
      setShortcuts(scs || [])
      setHistory(hist || [])
      setTunnels(tuns || [])
      if (cfg) {
        setSettings({
          ...DEFAULT_SETTINGS,
          ...cfg,
          theme: normalizeSkinId(cfg.theme),
        })
        setSettingsReloadSeq((n) => n + 1)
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
    probingServerIds: hosts.probingServerIds,
    probeServersLatency: hosts.probeServersLatency,
    probeSingleServerLatency: hosts.probeSingleServerLatency,
    sshKeys: keys.sshKeys,
    shortcuts: tools.shortcuts,
    setShortcuts: tools.setShortcuts,
    history: tools.history,
    tunnels,
    setTunnels,
    reloadTunnels,
    settings: settingsSlice.settings,
    setSettings: settingsSlice.setSettings,
    settingsReloadSeq,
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