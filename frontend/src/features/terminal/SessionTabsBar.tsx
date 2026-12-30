import React from 'react'
import { ArrowUpCircle, Radio, Terminal, X } from 'lucide-react'
import type { SessionInfo, UpdateCheckResult } from '../../types'
import { api } from '../../wailsApi'

interface Props {
  sessions: SessionInfo[]
  activeSessionId: string | null
  isServersView: boolean
  broadcastEnabled?: boolean
  updateInfo: UpdateCheckResult | null
  onSelectSession: (sessionId: string) => void
  onCloseSession: (sessionId: string) => void
  onToggleBroadcast?: () => void
}

export const SessionTabsBar: React.FC<Props> = React.memo(({
  sessions,
  activeSessionId,
  isServersView,
  broadcastEnabled = false,
  updateInfo,
  onSelectSession,
  onCloseSession,
  onToggleBroadcast,
}) => {
  const connectedCount = sessions.filter((s) => s.status === 'connected').length
  const broadcastActive = broadcastEnabled && connectedCount >= 2

  return (
    <div className="h-10 bg-ag-rail border-b border-ag-border flex items-center justify-between px-2 gap-2 shrink-0 select-none relative z-30">
      <div role="tablist" className="flex items-center gap-1 overflow-x-auto min-w-0 flex-1">
        {sessions.map((sess) => {
          const isSelected = isServersView && activeSessionId === sess.sessionId
          const isBroadcastTarget = broadcastActive && sess.status === 'connected'
          const dotCls =
            sess.status === 'connected'
              ? 'bg-emerald-400'
              : sess.status === 'connecting'
              ? 'bg-amber-400 animate-pulse'
              : 'bg-rose-400'
          return (
            <div
              key={sess.sessionId}
              role="tab"
              tabIndex={0}
              aria-selected={isSelected}
              onClick={() => onSelectSession(sess.sessionId)}
              onAuxClick={(e) => {
                if (e.button === 1) {
                  e.preventDefault()
                  onCloseSession(sess.sessionId)
                }
              }}
              onKeyDown={(e) => {
                if (e.target !== e.currentTarget) return
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  onSelectSession(sess.sessionId)
                }
              }}
              className={`group flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs cursor-pointer transition border shrink-0 max-w-[220px] focus:outline-none focus-visible:ring-1 focus-visible:ring-ag-accent/60 ${
                isSelected
                  ? isBroadcastTarget
                    ? 'bg-ag-bg border-amber-500/45 border-t-amber-400 text-ag-text shadow-sm'
                    : 'bg-ag-bg border-ag-borderStrong border-t-ag-accent/80 text-ag-text shadow-sm'
                  : 'bg-transparent border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-elevated/55'
              }`}
            >
              <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
              <span className="truncate font-medium">{sess.serverName}</span>
              {isBroadcastTarget && (
                <span
                  title="广播目标"
                  className="w-1.5 h-1.5 rounded-full bg-amber-400 shrink-0 shadow-[0_0_6px_rgba(251,191,36,0.75)]"
                />
              )}
              <button
                type="button"
                aria-label={`关闭会话 ${sess.serverName}`}
                onClick={(e) => {
                  e.stopPropagation()
                  onCloseSession(sess.sessionId)
                }}
                className="p-0.5 rounded hover:bg-ag-hover text-ag-subtle hover:text-ag-text opacity-60 group-hover:opacity-100"
              >
                <X className="w-3 h-3" />
              </button>
            </div>
          )
        })}
        {sessions.length === 0 && (
          <div className="px-2 text-xs text-ag-subtle flex items-center gap-1.5">
            <Terminal className="w-3.5 h-3.5 text-indigo-400" />
            暂无活动会话
          </div>
        )}
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        {sessions.length >= 2 && onToggleBroadcast && (
          <button
            type="button"
            onClick={onToggleBroadcast}
            aria-pressed={broadcastEnabled}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-medium transition ${
              broadcastEnabled
                ? 'bg-amber-500/20 border-amber-500/45 text-amber-200'
                : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text hover:bg-ag-elevated'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${broadcastEnabled ? 'text-amber-300' : ''}`} />
            <span>{broadcastActive ? `广播 (${connectedCount})` : '广播'}</span>
          </button>
        )}

        {updateInfo?.hasUpdate && (
          <button
            type="button"
            onClick={() => void api.openExternalURL(updateInfo.releaseUrl || updateInfo.downloadUrl).catch(() => {})}
            title={`新版本 v${updateInfo.latestVersion}`}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-[11px] font-medium shrink-0 transition"
          >
            <ArrowUpCircle className="w-3.5 h-3.5" />
            <span>新版本 v{updateInfo.latestVersion}</span>
          </button>
        )}
      </div>
    </div>
  )
})
