import React, { useEffect, useRef, useState } from 'react'
import { ArrowUpCircle, Check, Palette, Radio, Terminal, X } from 'lucide-react'
import type { SessionInfo, UpdateCheckResult } from '../../types'
import { api } from '../../wailsApi'
import { BUILTIN_SKINS, getSkinSpec, normalizeSkinId, type SkinId } from '../../shared/theme/skins'

interface Props {
  sessions: SessionInfo[]
  activeSessionId: string | null
  isServersView: boolean
  broadcastEnabled?: boolean
  currentTheme?: string
  updateInfo: UpdateCheckResult | null
  onSelectSession: (sessionId: string) => void
  onCloseSession: (sessionId: string) => void
  onToggleBroadcast?: () => void
  onSelectTheme?: (skinId: SkinId) => void
}

export const SessionTabsBar: React.FC<Props> = React.memo(({
  sessions,
  activeSessionId,
  isServersView,
  broadcastEnabled = false,
  currentTheme = 'dark',
  updateInfo,
  onSelectSession,
  onCloseSession,
  onToggleBroadcast,
  onSelectTheme,
}) => {
  const connectedCount = sessions.filter((s) => s.status === 'connected').length
  const broadcastActive = broadcastEnabled && connectedCount >= 2
  const [skinMenuOpen, setSkinMenuOpen] = useState(false)
  const menuRef = useRef<HTMLDivElement | null>(null)
  const activeSkinId = normalizeSkinId(currentTheme)
  const activeSkin = getSkinSpec(activeSkinId)

  useEffect(() => {
    if (!skinMenuOpen) return
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setSkinMenuOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSkinMenuOpen(false)
    }
    window.addEventListener('mousedown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('mousedown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [skinMenuOpen])

  return (
    <div className="h-10 bg-ag-sidebar border-b border-ag-border flex items-center justify-between px-2 gap-2 shrink-0 select-none relative z-30">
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
              className={`group flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs cursor-pointer transition border shrink-0 max-w-[220px] focus:outline-none focus-visible:ring-1 focus-visible:ring-indigo-500/60 ${
                isSelected
                  ? isBroadcastTarget
                    ? 'bg-ag-panel border-amber-500/45 text-ag-text shadow-sm'
                    : 'bg-ag-panel border-ag-borderStrong text-ag-text shadow-sm'
                  : 'bg-transparent border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-elevated/60'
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

        {onSelectTheme && (
          <div ref={menuRef} className="relative">
            <button
              type="button"
              onClick={() => setSkinMenuOpen((v) => !v)}
              title={`外观皮肤 · ${activeSkin.label}`}
              aria-label={`外观皮肤 · ${activeSkin.label}`}
              aria-expanded={skinMenuOpen}
              className="inline-flex items-center gap-1.5 px-2 py-1 rounded-lg bg-ag-panel hover:bg-ag-elevated border border-ag-border text-ag-muted hover:text-ag-text text-xs transition"
            >
              <Palette className="w-3.5 h-3.5 text-indigo-300" />
              <span className="hidden sm:inline">{activeSkin.label}</span>
            </button>

            {skinMenuOpen && (
              <div
                role="menu"
                className="absolute right-0 top-full mt-1.5 w-36 rounded-xl bg-ag-panel border border-ag-borderStrong shadow-ag p-1 z-50"
              >
                {BUILTIN_SKINS.map((skin) => {
                  const selected = skin.id === activeSkinId
                  return (
                    <button
                      key={skin.id}
                      type="button"
                      role="menuitemradio"
                      aria-checked={selected}
                      onClick={() => {
                        setSkinMenuOpen(false)
                        onSelectTheme(skin.id)
                      }}
                      className={`w-full px-2.5 py-1.5 rounded-lg text-xs flex items-center justify-between gap-2 transition ${
                        selected
                          ? 'bg-indigo-500/15 text-ag-text font-medium'
                          : 'text-ag-muted hover:text-ag-text hover:bg-ag-hover'
                      }`}
                    >
                      <span className="flex items-center gap-1.5 truncate">
                        <span
                          className="w-2.5 h-2.5 rounded-full border border-black/20 shrink-0"
                          style={{ backgroundColor: skin.swatches[2] }}
                        />
                        <span className="truncate">{skin.label}</span>
                      </span>
                      {selected && <Check className="w-3.5 h-3.5 text-indigo-300 shrink-0" />}
                    </button>
                  )
                })}
              </div>
            )}
          </div>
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
