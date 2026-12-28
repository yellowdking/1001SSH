import { useCallback, useMemo, useRef } from 'react'
import type { MutableRefObject } from 'react'
import type { AppSettings, ServerView, SessionInfo } from '../../types'
import type { SidebarTab } from '../hosts/Sidebar'
import { createSessionActions, type AutocompleteToggleState } from './useSessionActions'
import type { TerminalActions } from './terminalStream'
import type { Toast } from '../../shared/hooks/sliceContext'

type Setter<T> = (v: T | ((prev: T) => T)) => void

interface Params {
  nav: SidebarTab
  setNav: (t: SidebarTab) => void
  activeSessionId: string | null
  setActiveSessionId: Setter<string | null>
  drawer: 'none' | 'history' | 'shortcuts'
  sessions: SessionInfo[]
  servers: ServerView[]
  settings: AppSettings
  setSettings: Parameters<typeof createSessionActions>[0]['setSettings']
  setSessions: Setter<SessionInfo[]>
  setSftpOpenBySession: Setter<Record<string, boolean>>
  setShortcuts: Parameters<typeof createSessionActions>[0]['setShortcuts']
  closedSessionIdsRef: MutableRefObject<Set<string>>
  reloadServers: () => Promise<void>
  confirm: Parameters<typeof createSessionActions>[0]['confirm']
  notify: Toast
  estimateInitialPty: (el: HTMLDivElement | null, fontSize: number, autoOpenSftp: boolean, drawerOpen: boolean) => { cols: number; rows: number }
  wsRef: MutableRefObject<HTMLDivElement | null>
  getBroadcastSessionIds?: () => string[]
}

/** Terminal-slice controller: session actions plus the refs they close over. */
export function useTerminalController(p: Params) {
  const navRef = useRef(p.nav)
  navRef.current = p.nav
  const sidRef = useRef(p.activeSessionId)
  sidRef.current = p.activeSessionId
  const drwRef = useRef(p.drawer)
  drwRef.current = p.drawer
  const sessionsRef = useRef(p.sessions)
  sessionsRef.current = p.sessions
  const serversRef = useRef(p.servers)
  serversRef.current = p.servers
  const settingsRef = useRef(p.settings)
  settingsRef.current = p.settings
  const autocompleteToggleStateRef = useRef<AutocompleteToggleState>({
    seq: 0,
    lastConfirmedSeq: 0,
    inFlight: 0,
    confirmedEnabled: p.settings.autocompleteEnabled,
  })
  if (autocompleteToggleStateRef.current.inFlight === 0) {
    autocompleteToggleStateRef.current.confirmedEnabled = p.settings.autocompleteEnabled
  }
  const broadcastFnRef = useRef(p.getBroadcastSessionIds)
  broadcastFnRef.current = p.getBroadcastSessionIds
  const terminalActionsRef = useRef<Map<string, TerminalActions>>(new Map())

  const registerTerminalActions = useCallback((sessionId: string, actions: TerminalActions | null) => {
    if (actions) terminalActionsRef.current.set(sessionId, actions)
    else terminalActionsRef.current.delete(sessionId)
  }, [])

  const { estimateInitialPty, wsRef, notify } = p
  const estimatePty = useCallback(
    () =>
      estimateInitialPty(
        wsRef.current,
        settingsRef.current.terminalFontSize,
        settingsRef.current.autoOpenSftp,
        drwRef.current !== 'none'
      ),
    [estimateInitialPty, wsRef]
  )

  const { setActiveSessionId, closedSessionIdsRef, setSessions, setSftpOpenBySession, setShortcuts, setSettings, reloadServers, confirm } = p
  const act = useMemo(
    () =>
      createSessionActions({
        activeNav: navRef.current,
        activeNavRef: navRef,
        setActiveNav: p.setNav,
        activeSessionId: sidRef.current,
        activeSessionIdRef: sidRef,
        setActiveSessionId,
        sessionsRef,
        closedSessionIdsRef,
        terminalActionsRef,
        setSessions,
        setSftpOpenBySession,
        setShortcuts,
        settings: settingsRef.current,
        settingsRef,
        autocompleteToggleStateRef,
        setSettings,
        reloadServers,
        confirm,
        showToast: notify,
        estimatePty,
        getBroadcastSessionIds: () => broadcastFnRef.current?.() || [],
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [setActiveSessionId, closedSessionIdsRef, setSessions, setSftpOpenBySession, setShortcuts, setSettings, reloadServers, confirm, notify, estimatePty]
  )

  const handleToggleAutocomplete = useCallback(() => { void act.handleToggleAutocomplete() }, [act])
  const reconnect = useCallback((id: string, replaceSessionId?: string) => {
    const t = serversRef.current.find((s) => s.id === id)
    if (t) void act.handleConnectServer(t, replaceSessionId)
    else notify('该服务器已被删除，无法重新连接', 'error')
  }, [act, notify])

  return { act, registerTerminalActions, handleToggleAutocomplete, reconnect }
}
