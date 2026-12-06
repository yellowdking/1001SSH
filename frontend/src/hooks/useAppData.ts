import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  AppSettings,
  CommandRecord,
  CommandShortcut,
  ServerView,
  SessionInfo,
  SSHKeyMeta,
  UpdateCheckResult,
  VaultLockState,
  VaultSecurityInfo,
} from '../types'
import { api } from '../wailsApi'
import { errMsg } from '../utils/errors'
import { DEFAULT_TERMINAL_FONT } from '../components/terminalTheme'
import { clearAllTerminalBuffers, discardTerminalBuffer, pushTerminalData } from './terminalStream'

function sameSettings(a: AppSettings, b: AppSettings): boolean {
  const keys = Object.keys(a) as Array<keyof AppSettings>
  if (keys.length !== Object.keys(b).length) return false
  for (const k of keys) {
    if (a[k] !== b[k]) return false
  }
  return true
}

const DEFAULT_SETTINGS: AppSettings = {
  autocompleteEnabled: true,
  autocompleteFromHistory: true,
  autoOpenSftp: true,
  terminalFontFamily: DEFAULT_TERMINAL_FONT,
  terminalFontSize: 14,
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
}

export function useAppData(showToast: (text: string, type?: 'info' | 'error') => void) {
  const [servers, setServers] = useState<ServerView[]>([])
  const [sshKeys, setSshKeys] = useState<SSHKeyMeta[]>([])
  const [shortcuts, setShortcuts] = useState<CommandShortcut[]>([])
  const [history, setHistory] = useState<CommandRecord[]>([])
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS)
  const [securityInfo, setSecurityInfo] = useState<VaultSecurityInfo | null>(null)
  const [lockState, setLockState] = useState<VaultLockState | null>(null)
  const [appVersion, setAppVersion] = useState('2.0.2')
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null)
  const [initialLoaded, setInitialLoaded] = useState(false)
  const [sessions, setSessions] = useState<SessionInfo[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const [sftpOpenBySession, setSftpOpenBySession] = useState<Record<string, boolean>>({})

  const mountedRef = useRef(true)
  const loadSeqRef = useRef(0)
  const closedSessionIdsRef = useRef<Set<string>>(new Set())
  const sessionsRef = useRef<SessionInfo[]>([])
  sessionsRef.current = sessions
  const lockedRef = useRef<boolean>(Boolean(lockState?.locked))
  lockedRef.current = Boolean(lockState?.locked)
  const autoOpenSftpRef = useRef(settings.autoOpenSftp)
  autoOpenSftpRef.current = settings.autoOpenSftp

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      loadSeqRef.current++
    }
  }, [])

  const purgeLockedWorkspaceState = useCallback(() => {
    lockedRef.current = true
    loadSeqRef.current++
    for (const s of sessionsRef.current) {
      closedSessionIdsRef.current.add(s.sessionId)
      discardTerminalBuffer(s.sessionId)
    }
    clearAllTerminalBuffers()
    sessionsRef.current = []
    setInitialLoaded(false)
    setSessions([])
    setActiveSessionId(null)
    setSftpOpenBySession({})
    setServers([])
    setSshKeys([])
    setShortcuts([])
    setHistory([])
  }, [])

  useEffect(() => {
    if (lockState?.locked) {
      purgeLockedWorkspaceState()
    }
  }, [lockState?.locked, purgeLockedWorkspaceState])

  const reloadServers = useCallback(async () => {
    try {
      const list = await api.listServers()
      if (!mountedRef.current || lockedRef.current) return
      setServers(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载服务器列表失败: ${errMsg(err)}`, 'error')
    }
  }, [showToast])

  const reloadKeys = useCallback(async () => {
    try {
      const list = await api.listSSHKeys()
      if (!mountedRef.current || lockedRef.current) return
      setSshKeys(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载密钥列表失败: ${errMsg(err)}`, 'error')
    }
  }, [showToast])

  const reloadShortcuts = useCallback(async () => {
    try {
      const list = await api.listShortcuts()
      if (!mountedRef.current || lockedRef.current) return
      setShortcuts(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载快捷命令失败: ${errMsg(err)}`, 'error')
    }
  }, [showToast])

  const reloadHistory = useCallback(async () => {
    try {
      const list = await api.listCommandHistory('', 400)
      if (!mountedRef.current || lockedRef.current) return
      setHistory(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载命令历史失败: ${errMsg(err)}`, 'error')
    }
  }, [showToast])

  const loadAll = useCallback(async () => {
    const seq = ++loadSeqRef.current
    try {
      const [lock, ver] = await Promise.all([
        api.getVaultLockState().catch(() => null),
        api.getAppVersion().catch(() => ''),
      ])
      if (!mountedRef.current || seq !== loadSeqRef.current) return
      if (ver) setAppVersion(ver)
      if (lock) {
        lockedRef.current = lock.locked
        setLockState(lock)
        if (lock.locked) {
          purgeLockedWorkspaceState()
          return
        }
      }
      const [srvs, keys, scs, hist, cfg, sec] = await Promise.all([
        api.listServers(),
        api.listSSHKeys(),
        api.listShortcuts(),
        api.listCommandHistory('', 400),
        api.getSettings(),
        api.getVaultSecurityInfo(),
      ])
      if (!mountedRef.current || lockedRef.current || seq !== loadSeqRef.current) return
      setServers(srvs || [])
      setSshKeys(keys || [])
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
  }, [purgeLockedWorkspaceState, showToast])

  useEffect(() => { void loadAll() }, [loadAll])

  // Silent startup GitHub update check when enabled
  useEffect(() => {
    if (!initialLoaded || !settings.checkUpdatesOnStartup || lockState?.locked) return
    let cancelled = false
    const t = setTimeout(() => {
      void api.checkForUpdates().then((res) => { if (!cancelled && mountedRef.current && !lockedRef.current && res) setUpdateInfo(res) }).catch(() => {})
    }, 2500)
    return () => { cancelled = true; clearTimeout(t) }
  }, [initialLoaded, settings.checkUpdatesOnStartup, lockState?.locked])

  useEffect(() => {
    const unsubStatus = api.onEvent<SessionInfo>('session:status', (info) => {
      if (lockedRef.current || closedSessionIdsRef.current.has(info.sessionId)) return
      setSessions((prev) => {
        const idx = prev.findIndex((s) => s.sessionId === info.sessionId)
        if (idx === -1) return [...prev, info]
        const next = [...prev]
        next[idx] = info
        return next
      })
      if (info.status === 'connected' && info.sftpReady && autoOpenSftpRef.current) {
        setSftpOpenBySession((prev) => ({ ...prev, [info.sessionId]: prev[info.sessionId] ?? true }))
      }
    })
    const unsubTermData = api.onEvent<{ sessionId: string; data: string }>('terminal:data', (p) => {
      if (lockedRef.current || !p?.sessionId || !p.data || closedSessionIdsRef.current.has(p.sessionId)) return
      pushTerminalData(p.sessionId, p.data)
    })
    const unsubCmd = api.onEvent<CommandRecord>('command:recorded', (rec) => {
      if (lockedRef.current) return
      setHistory((prev) => [rec, ...prev].slice(0, 500))
    })
    return () => { unsubStatus(); unsubTermData(); unsubCmd() }
  }, [])

  return {
    servers, sshKeys, shortcuts, setShortcuts, history, settings, setSettings,
    securityInfo, lockState, appVersion, updateInfo, setUpdateInfo,
    sessions, setSessions, closedSessionIdsRef, activeSessionId, setActiveSessionId,
    sftpOpenBySession, setSftpOpenBySession,
    loadAll, reloadServers, reloadKeys, reloadShortcuts, reloadHistory,
  }
}
