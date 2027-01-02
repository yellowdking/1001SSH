import React, { Suspense, lazy, useCallback, useEffect, useRef, useState } from 'react'
import { AlertCircle, Radio } from 'lucide-react'
import type { AppSettings, RemoteProxyStatus, SessionInfo } from '../../types'
import type { TerminalActions } from './terminalStream'
import { api } from '../../wailsApi'
import { useAutocomplete } from './useAutocomplete'
import { useSessionPrompts } from './useSessionPrompts'
import { useTerminalInstance } from './useTerminalInstance'
import { copyToClipboard, errMsg, readFromClipboard } from '../../shared/utils/errors'
import { TerminalToolbar } from './TerminalToolbar'
import { TerminalSearchBar } from './TerminalSearchBar'
import { AutocompletePopup } from './AutocompletePopup'
import { DockerUpdatePopup } from './DockerUpdatePopup'
import { MonitorBar } from './MonitorBar'

const PasteGuardModal = lazy(() => import('./PasteGuardModal').then((m) => ({ default: m.PasteGuardModal })))

interface TerminalPaneProps {
  session: SessionInfo
  tmuxAutoAttach?: boolean
  active: boolean
  settings: AppSettings
  showSftp: boolean
  rightDrawer: 'none' | 'history' | 'shortcuts'
  broadcastCount?: number
  runningTunnelCount?: number
  onToggleSftp: () => void
  onToggleRightDrawer: (mode: 'history' | 'shortcuts') => void
  onToggleAutocomplete: () => void
  onReconnect: (serverId: string, replaceSessionId?: string) => void
  onOpenTunnels?: (serverId: string) => void
  onOpenOps?: () => void
  onOpenHealthOps?: () => void
  onOpenDockerOps?: () => void
  onOpenSetip?: () => void
  onToast?: (msg: string, type?: 'info' | 'warning' | 'error') => void
  getBroadcastSessionIds?: () => string[]
  onRegisterTerminal?: (sessionId: string, actions: TerminalActions | null) => void
}

interface PendingPaste {
  text: string
  bracketedPasteActive: boolean
}

export const TerminalPane: React.FC<TerminalPaneProps> = React.memo(({
  session, tmuxAutoAttach = false, active, settings, showSftp, rightDrawer, broadcastCount = 0, runningTunnelCount = 0,
  onToggleSftp, onToggleRightDrawer, onToggleAutocomplete, onReconnect, onOpenTunnels, onOpenOps, onOpenHealthOps, onOpenDockerOps, onOpenSetip, onToast, getBroadcastSessionIds, onRegisterTerminal,
}) => {
  const inputLineRef = useRef('')
  const focusTermRef = useRef<() => void>(() => {})
  const searchInputRef = useRef<HTMLInputElement | null>(null)
  const [showSearch, setShowSearch] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [pendingPaste, setPendingPaste] = useState<PendingPaste | null>(null)
  const [proxyStatus, setProxyStatus] = useState<RemoteProxyStatus | null>(null)
  const [proxyBusy, setProxyBusy] = useState(false)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (!session.sessionId) return
    return api.onEvent<RemoteProxyStatus>('proxy:session-status', (ev) => {
      if (!ev || ev.sessionId !== session.sessionId) return
      setProxyStatus(ev)
    })
  }, [session.sessionId])

  useEffect(() => {
    if (session.status !== 'connected' || !session.sessionId) {
      setProxyStatus(null)
      setProxyBusy(false)
      return
    }
    if (!active) return
    let cancelled = false
    void api
      .sessionProxyGetStatus(session.sessionId)
      .then((st) => {
        if (!cancelled && mountedRef.current && st) {
          setProxyStatus(st)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [session.status, session.sessionId, active])

  const handleToggleProxy = useCallback(async () => {
    if (session.status !== 'connected' || !session.sessionId || proxyBusy) return
    const nextEnabled = !proxyStatus?.enabled
    setProxyBusy(true)
    try {
      const st = await api.sessionProxySetEnabled(session.sessionId, nextEnabled, true)
      if (mountedRef.current && st) {
        setProxyStatus(st)
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast?.(errMsg(err), 'error')
      }
    } finally {
      if (mountedRef.current) {
        setProxyBusy(false)
      }
    }
  }, [session.status, session.sessionId, proxyBusy, proxyStatus?.enabled, onToast])

  const ac = useAutocomplete({
    enabled: settings.autocompleteEnabled,
    includeHistory: settings.autocompleteFromHistory,
    serverId: session.serverId,
    sessionId: session.sessionId,
    inputLineRef,
    onFocusTerminal: () => focusTermRef.current(),
    getBroadcastSessionIds,
  })

  const prompts = useSessionPrompts({
    sessionId: session.sessionId,
    serverId: session.serverId,
    homeDir: session.homeDir,
    status: session.status,
    onToast,
  })

  const resetTrackerRef = useRef<() => void>(() => {})

  const resetInputLine = useCallback(() => {
    resetTrackerRef.current()
    inputLineRef.current = ''
    ac.clearSuggestions(false)
  }, [ac.clearSuggestions])

  const openSearch = useCallback(() => {
    setShowSearch(true)
    requestAnimationFrame(() => {
      const input = searchInputRef.current
      if (input) {
        input.focus()
        input.select()
      }
    })
  }, [])

  const { containerRef, termRef, searchAddonRef, pasteText, fillInput, commitPaste, resetTracker } = useTerminalInstance({
    sessionId: session.sessionId,
    status: session.status,
    active,
    tmuxAutoAttach,
    showSftp,
    rightDrawer,
    settings,
    suggestionsRef: ac.suggestionsRef,
    inputLineRef,
    onRequestSuggestions: (line, immediate) => ac.requestSuggestions(line, immediate),
    onClearSuggestions: () => ac.clearSuggestions(true),
    onResetAutocomplete: resetInputLine,
    onMoveSelection: ac.moveSelection,
    onApplySelected: ac.applySelected,
    onOpenSearch: openSearch,
    onPasteGuard: (text, bracketedPasteActive) =>
      setPendingPaste({ text, bracketedPasteActive }),
    onToast,
    getBroadcastSessionIds,
  })
  resetTrackerRef.current = resetTracker
  focusTermRef.current = () => termRef.current?.focus()

  useEffect(() => {
    if (!onRegisterTerminal) return
    onRegisterTerminal(session.sessionId, { pasteText, fillInput, resetInputLine })
    return () => {
      onRegisterTerminal(session.sessionId, null)
    }
  }, [onRegisterTerminal, session.sessionId, pasteText, fillInput, resetInputLine])

  const closeSearch = useCallback(() => {
    setShowSearch(false)
    searchAddonRef.current?.clearDecorations()
    termRef.current?.focus()
  }, [searchAddonRef, termRef])

  const toggleSearch = useCallback(() => {
    if (showSearch) {
      closeSearch()
    } else {
      openSearch()
    }
  }, [showSearch, closeSearch, openSearch])

  const handleSearchChange = useCallback(
    (v: string) => {
      setSearchTerm(v)
      if (!v) {
        searchAddonRef.current?.clearDecorations()
        return
      }
      searchAddonRef.current?.findNext(v, { incremental: true })
    },
    [searchAddonRef]
  )

  const isBroadcastActive = broadcastCount >= 2 && session.status === 'connected'

  return (
    <div className={`flex flex-col min-h-0 min-w-0 flex-1 bg-ag-bg ag-terminal-shell relative ${isBroadcastActive ? 'border-t-2 border-amber-400/85' : ''}`}>
      <TerminalToolbar
        session={session}
        autocompleteEnabled={settings.autocompleteEnabled}
        showSearch={showSearch}
        showSftp={showSftp}
        rightDrawer={rightDrawer}
        runningTunnelCount={runningTunnelCount}
        proxyStatus={proxyStatus}
        proxyBusy={proxyBusy}
        onToggleProxy={() => void handleToggleProxy()}
        onReconnect={onReconnect}
        onToggleAutocomplete={onToggleAutocomplete}
        onToggleSearch={toggleSearch}
        onToggleSftp={onToggleSftp}
        onToggleRightDrawer={onToggleRightDrawer}
        onOpenTunnels={onOpenTunnels}
        onOpenOps={onOpenOps}
        onOpenSetip={onOpenSetip}
      />
      {isBroadcastActive && (
        <div
          role="status"
          className="px-3 py-1 border-b border-amber-500/35 bg-amber-500/15 text-amber-200 text-[11px] font-medium flex items-center gap-1.5 shrink-0 select-none"
        >
          <Radio className="w-3 h-3 text-amber-300 shrink-0" />
          <span>广播输入 · {broadcastCount} 台主机</span>
        </div>
      )}
      {session.status === 'error' && session.error && (
        <div
          role="alert"
          className="px-3 py-2 border-b border-rose-500/30 bg-rose-950/50 text-rose-200 text-xs flex items-center justify-between gap-2 shrink-0"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <span className="truncate font-mono" title={session.error}>
              连接失败：{session.error}
            </span>
          </div>
          <button
            type="button"
            onClick={() => onReconnect(session.serverId, session.sessionId)}
            className="shrink-0 px-2 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/35 text-rose-100 text-[11px] transition"
          >
            重试连接
          </button>
        </div>
      )}
      {showSearch && (
        <TerminalSearchBar
          value={searchTerm}
          inputRef={searchInputRef}
          onChange={handleSearchChange}
          onPrev={() => { if (searchTerm) searchAddonRef.current?.findPrevious(searchTerm) }}
          onNext={() => { if (searchTerm) searchAddonRef.current?.findNext(searchTerm) }}
          onClose={closeSearch}
        />
      )}
      <div className="flex-1 min-h-0 w-full relative overflow-hidden">
        <div
          ref={containerRef}
          className="w-full h-full"
          onContextMenu={(e) => {
            e.preventDefault()
            const sel = termRef.current?.getSelection()
            if (sel) {
              void copyToClipboard(sel)
              termRef.current?.clearSelection()
            } else {
              void readFromClipboard().then((t) => { if (t) pasteText(t) })
            }
          }}
        />
        <AutocompletePopup
          suggestions={settings.autocompleteEnabled ? ac.suggestions : []}
          selectedIdx={ac.selectedIdx}
          inputLine={ac.queryLine}
          onSelectIndex={ac.setSelectedIdx}
          onApply={(item) => void ac.applySuggestion(item)}
          composePrompt={prompts.activeComposePrompt}
          composeProgress={prompts.composeProgress}
          onRunComposeUpdate={(mode) => void prompts.runComposeUpdate(mode)}
          onDismissComposePrompt={prompts.dismissComposePrompt}
          setipPrompt={prompts.setipPrompt}
          setipSyncing={prompts.setipSyncing}
          onSyncSetipLists={() => void prompts.syncAndPushSetipLists()}
          onDismissSetipPrompt={prompts.dismissSetipPrompt}
        />
        <DockerUpdatePopup
          summary={prompts.dockerUpdate}
          updatingImage={prompts.dockerUpdatingImage}
          offsetTop={Boolean(prompts.activeComposePrompt || prompts.setipPrompt)}
          onUpdateImage={(img, mode, dir) => void prompts.updateDockerImage(img, mode, dir)}
          onOpenContainers={onOpenDockerOps}
          onDismiss={prompts.dismissDockerUpdate}
        />
      </div>
      <MonitorBar
        sessionId={session.sessionId}
        status={session.status}
        active={active}
        enabled={settings.monitorBarEnabled}
        healthReport={prompts.healthReport}
        onOpenOps={onOpenOps}
        onOpenHealthOps={onOpenHealthOps}
      />
      {pendingPaste && (
        <Suspense fallback={null}>
          <PasteGuardModal
            open
            initialText={pendingPaste.text}
            bracketedPasteActive={pendingPaste.bracketedPasteActive}
            onConfirm={(finalText) => { setPendingPaste(null); commitPaste(finalText) }}
            onCancel={() => { setPendingPaste(null); termRef.current?.focus() }}
          />
        </Suspense>
      )}
    </div>
  )
})
