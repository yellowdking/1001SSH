import type { Dispatch, MutableRefObject, SetStateAction } from 'react'
import type { AppSettings, CommandShortcut, ServerView, SessionInfo } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import type { ConfirmOptions } from '../../shared/hooks/useActionDialogs'
import type { SidebarTab } from '../hosts/Sidebar'
import { discardTerminalBuffer, type TerminalActions } from './terminalStream'
import { getRegisteredSessionTracker } from './autocomplete'

export interface AutocompleteToggleState {
  seq: number
  lastConfirmedSeq: number
  inFlight: number
  confirmedEnabled: boolean
}

interface ActionDeps {
  activeNav: SidebarTab
  activeNavRef?: MutableRefObject<SidebarTab>
  setActiveNav: (tab: SidebarTab) => void
  activeSessionId: string | null
  activeSessionIdRef?: MutableRefObject<string | null>
  setActiveSessionId: Dispatch<SetStateAction<string | null>>
  sessionsRef: MutableRefObject<SessionInfo[]>
  closedSessionIdsRef: MutableRefObject<Set<string>>
  terminalActionsRef: MutableRefObject<Map<string, TerminalActions>>
  setSessions: Dispatch<SetStateAction<SessionInfo[]>>
  setSftpOpenBySession: Dispatch<SetStateAction<Record<string, boolean>>>
  setShortcuts: Dispatch<SetStateAction<CommandShortcut[]>>
  settings: AppSettings
  settingsRef?: MutableRefObject<AppSettings>
  autocompleteToggleStateRef?: MutableRefObject<AutocompleteToggleState>
  setSettings: Dispatch<SetStateAction<AppSettings>>
  estimatePty: () => { cols: number; rows: number }
  reloadServers: () => Promise<void>
  confirm: (opts: ConfirmOptions) => Promise<boolean>
  showToast: (text: string, type?: 'info' | 'error') => void
  getBroadcastSessionIds?: () => string[]
}

export function createSessionActions(d: ActionDeps) {
  const getActiveNav = () => (d.activeNavRef ? d.activeNavRef.current : d.activeNav)
  const getActiveSessionId = () => (d.activeSessionIdRef ? d.activeSessionIdRef.current : d.activeSessionId)
  const getSettings = () => (d.settingsRef ? d.settingsRef.current : d.settings)

  const reconnectingIds = new Set<string>()
  const connectingServerIds = new Set<string>()
  const lastConnectAtByServer = new Map<string, number>()
  const CONNECT_DEBOUNCE_MS = 600

  const handleConnectServer = async (srv: ServerView, replaceSessionId?: string) => {
    if (replaceSessionId) {
      if (reconnectingIds.has(replaceSessionId)) return
      reconnectingIds.add(replaceSessionId)
    } else {
      const now = Date.now()
      const last = lastConnectAtByServer.get(srv.id) || 0
      if (connectingServerIds.has(srv.id) || now - last < CONNECT_DEBOUNCE_MS) {
        return
      }
      connectingServerIds.add(srv.id)
      lastConnectAtByServer.set(srv.id, now)
    }
    try {
      d.setActiveNav('servers')
      const { cols, rows } = d.estimatePty()
      const sess = await api.connectServer(srv.id, cols, rows)
      if (d.closedSessionIdsRef.current.has(sess.sessionId)) {
        discardTerminalBuffer(sess.sessionId)
        return
      }
      if (replaceSessionId) {
        const closed = d.closedSessionIdsRef.current
        if (closed.has(replaceSessionId)) {
          // User closed the disconnected tab while reconnect was in flight.
          void api.disconnectSession(sess.sessionId).catch(() => {})
          discardTerminalBuffer(sess.sessionId)
          return
        }
        closed.add(replaceSessionId)
        if (closed.size > 200) {
          const oldest = closed.values().next().value
          if (oldest) closed.delete(oldest)
        }
        discardTerminalBuffer(replaceSessionId)
        d.setSessions((prev) => {
          const existingNew = prev.find((s) => s.sessionId === sess.sessionId)
          const merged = existingNew ?? sess
          const withoutDup = prev.filter((s) => s.sessionId !== sess.sessionId)
          const idx = withoutDup.findIndex((s) => s.sessionId === replaceSessionId)
          if (idx < 0) return [...withoutDup, merged]
          const next = [...withoutDup]
          next[idx] = merged
          return next
        })
        d.setSftpOpenBySession((prev) => {
          const prevOpen = prev[replaceSessionId]
          const next = { ...prev }
          delete next[replaceSessionId]
          if (prevOpen !== undefined) next[sess.sessionId] = prevOpen
          else if (getSettings().autoOpenSftp) next[sess.sessionId] = true
          return next
        })
        d.setActiveSessionId((cur) => (cur === replaceSessionId ? sess.sessionId : cur))
        void api.disconnectSession(replaceSessionId).catch(() => {})
        return
      }
      d.setSessions((prev) => (prev.some((s) => s.sessionId === sess.sessionId) ? prev : [...prev, sess]))
      d.setActiveSessionId(sess.sessionId)
      if (getSettings().autoOpenSftp) {
        d.setSftpOpenBySession((prev) => ({ ...prev, [sess.sessionId]: prev[sess.sessionId] ?? true }))
      }
    } catch (err) {
      d.showToast(`发起连接失败: ${errMsg(err)}`, 'error')
    } finally {
      if (replaceSessionId) reconnectingIds.delete(replaceSessionId)
      else connectingServerIds.delete(srv.id)
    }
  }

  const handleCloseSession = async (sessionId: string) => {
    const closed = d.closedSessionIdsRef.current
    if (closed.has(sessionId)) return
    closed.add(sessionId)
    if (closed.size > 200) {
      const oldest = closed.values().next().value
      if (oldest) closed.delete(oldest)
    }
    discardTerminalBuffer(sessionId)
    d.setSessions((prev) => prev.filter((s) => s.sessionId !== sessionId))
    d.setSftpOpenBySession((prev) => {
      if (!(sessionId in prev)) return prev
      const next = { ...prev }
      delete next[sessionId]
      return next
    })
    d.setActiveSessionId((cur) => {
      if (cur !== sessionId) return cur
      const remaining = d.sessionsRef.current.filter(
        (s) => s.sessionId !== sessionId && !closed.has(s.sessionId)
      )
      return remaining.length > 0 ? remaining[remaining.length - 1].sessionId : null
    })
    try {
      await api.disconnectSession(sessionId)
    } catch (err) {
      d.showToast(`断开会话失败: ${errMsg(err)}`, 'error')
    }
  }

  const handleDeleteServer = async (srv: ServerView) => {
    const ok = await d.confirm({
      title: '删除服务器',
      message: `确定删除服务器 "${srv.name}" (${srv.host}) 吗？`,
      confirmLabel: '删除',
    })
    if (!ok) return
    try {
      await api.deleteServer(srv.id)
      d.showToast(`已删除服务器 ${srv.name}`)
      await d.reloadServers()
    } catch (err) {
      d.showToast(`删除服务器失败: ${errMsg(err)}`, 'error')
    }
  }

  const handleToggleAutocomplete = async () => {
    const state = d.autocompleteToggleStateRef?.current ?? {
      seq: 0,
      lastConfirmedSeq: 0,
      inFlight: 0,
      confirmedEnabled: (d.settingsRef?.current ?? d.settings).autocompleteEnabled,
    }
    const baseSettings = d.settingsRef?.current ?? d.settings
    if (state.inFlight === 0) {
      state.confirmedEnabled = baseSettings.autocompleteEnabled
    }
    const seq = ++state.seq
    state.inFlight++
    const next: AppSettings = { ...baseSettings, autocompleteEnabled: !baseSettings.autocompleteEnabled }
    if (d.settingsRef) d.settingsRef.current = next
    d.setSettings(next)
    try {
      const saved = await api.saveSettings(next)
      if (seq >= state.lastConfirmedSeq) {
        state.lastConfirmedSeq = seq
        state.confirmedEnabled = saved.autocompleteEnabled
      }
      if (seq !== state.seq) return
      if (d.settingsRef) d.settingsRef.current = saved
      d.setSettings(saved)
      d.showToast(saved.autocompleteEnabled ? '已开启智能命令补齐' : '已关闭智能命令补齐')
    } catch (err) {
      if (seq === state.seq) {
        const cur = d.settingsRef?.current ?? next
        const rolledBack: AppSettings = { ...cur, autocompleteEnabled: state.confirmedEnabled }
        if (d.settingsRef) d.settingsRef.current = rolledBack
        d.setSettings(rolledBack)
        d.showToast(errMsg(err), 'error')
      }
    } finally {
      state.inFlight = Math.max(0, state.inFlight - 1)
    }
  }

  const fillActiveTerminal = (raw: string): boolean => {
    const activeSid = getActiveSessionId()
    if (!activeSid) {
      d.showToast('请先在左侧连接一台服务器', 'error')
      return false
    }
    const termAct = d.terminalActionsRef.current.get(activeSid)
    if (!termAct) {
      d.showToast('终端尚未就绪，请稍后重试', 'error')
      return false
    }
    const fillText = raw.replace(/[\r\n]+$/, '')
    if (getActiveNav() !== 'servers') d.setActiveNav('servers')
    if (fillText) {
      const isSingleLine = !/[\r\n]/.test(fillText)
      if (termAct.fillInput) {
        termAct.fillInput(fillText)
      } else {
        termAct.pasteText(fillText)
        if (isSingleLine) {
          const reg = getRegisteredSessionTracker(activeSid)
          if (reg) {
            const cur = reg.getCommittedLine()
            reg.setCommittedLine(cur + fillText)
          }
        }
      }
    }
    return true
  }

  const resolveConnectedTargets = (activeSid: string): string[] => {
    const bTargets = d.getBroadcastSessionIds?.() || []
    const sessions = d.sessionsRef.current
    if (bTargets.length >= 2) {
      const connectedSet = new Set(
        sessions.filter((s) => s.status === 'connected').map((s) => s.sessionId)
      )
      const filtered = bTargets.filter((id) => connectedSet.size === 0 || connectedSet.has(id))
      if (filtered.length >= 2) return filtered
    }
    const activeSess = sessions.find((s) => s.sessionId === activeSid)
    if (activeSess && activeSess.status !== 'connected') {
      return []
    }
    return [activeSid]
  }

  const handleRunCommand = async (cmd: string, execute: boolean): Promise<boolean> => {
    const activeSid = getActiveSessionId()
    if (!activeSid) {
      d.showToast('请先在左侧连接一台服务器', 'error')
      return false
    }
    if (!execute) {
      return fillActiveTerminal(cmd)
    }
    const targets = resolveConnectedTargets(activeSid)
    if (targets.length === 0) {
      d.showToast('当前会话未连接', 'error')
      return false
    }
    try {
      const trimmed = cmd.replace(/[\r\n]+$/, '')
      const isMultiLine = /[\r\n]/.test(trimmed)
      for (const id of targets) d.terminalActionsRef.current.get(id)?.resetInputLine()
      if (isMultiLine && typeof window !== 'undefined' && window.go?.main?.App?.RunShortcut) {
        await Promise.all(targets.map((id) => api.runShortcut(id, `raw:${cmd}`, true)))
      } else {
        const normalized = cmd.replace(/\r\n|\r|\n/g, '\r')
        const payload = normalized.endsWith('\r') ? normalized : normalized + '\r'
        if (targets.length >= 2) {
          await api.broadcastTerminalInput(targets, payload)
        } else {
          await api.writeTerminal(targets[0], payload)
        }
      }
      if (getActiveNav() !== 'servers') d.setActiveNav('servers')
      return true
    } catch (err) {
      d.showToast(`发送命令失败: ${errMsg(err)}`, 'error')
      return false
    }
  }

  const handleRunShortcut = async (sc: CommandShortcut, execute: boolean) => {
    const activeSid = getActiveSessionId()
    if (!activeSid) return d.showToast('请先在左侧连接一台服务器', 'error')
    if (!execute) {
      fillActiveTerminal(sc.command)
      return
    }
    const targets = resolveConnectedTargets(activeSid)
    if (targets.length === 0) {
      return d.showToast('当前会话未连接', 'error')
    }
    try {
      for (const id of targets) d.terminalActionsRef.current.get(id)?.resetInputLine()
      if (targets.length >= 2) {
        await Promise.all(targets.map((id) => api.runShortcut(id, sc.id, true)))
      } else {
        await api.runShortcut(targets[0], sc.id, true)
      }
      if (getActiveNav() !== 'servers') d.setActiveNav('servers')
      d.setShortcuts((await api.listShortcuts()) || [])
    } catch (err) {
      d.showToast(errMsg(err), 'error')
    }
  }

  return {
    handleConnectServer,
    handleCloseSession,
    handleDeleteServer,
    handleToggleAutocomplete,
    handleRunCommand,
    handleRunShortcut,
  }
}
