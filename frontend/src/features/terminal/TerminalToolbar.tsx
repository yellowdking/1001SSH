import React from 'react'
import { Activity, Bookmark, FolderTree, History, Loader2, RefreshCw, Search, Shield, Sparkles, Waypoints, Zap } from 'lucide-react'
import type { RemoteProxyStatus, SessionInfo } from '../../types'
import { isMacPlatform } from '../../shared/utils/errors'

export function formatSessionProxyPillLabel(status?: RemoteProxyStatus | null): string {
  if (status?.enabled && status.listenPort > 0) {
    return `会话代理 :${status.listenPort}`
  }
  return '会话代理'
}

interface Props {
  session: SessionInfo
  autocompleteEnabled: boolean
  showSearch: boolean
  showSftp: boolean
  rightDrawer: 'none' | 'history' | 'shortcuts'
  runningTunnelCount?: number
  proxyStatus?: RemoteProxyStatus | null
  proxyBusy?: boolean
  onToggleProxy?: () => void
  onReconnect: (serverId: string, replaceSessionId?: string) => void
  onToggleAutocomplete: () => void
  onToggleSearch: () => void
  onToggleSftp: () => void
  onToggleRightDrawer: (mode: 'history' | 'shortcuts') => void
  onOpenTunnels?: (serverId: string) => void
  onOpenOps?: () => void
  onOpenSetip?: () => void
}

function formatViaBadge(raw?: string): string {
  if (!raw) return ''
  const parts = raw
    .split('→')
    .map((seg) => seg.trim())
    .filter(Boolean)
    .map((seg) => {
      if (/^(?:SOCKS5|HTTP)\b/i.test(seg) || seg === '代理') return '代理'
      const jumpMatch = /^跳板\((.+)\)$/.exec(seg)
      if (jumpMatch) {
        const inner = jumpMatch[1].trim()
        return /:\d+$/.test(inner) ? '跳板' : `跳板 · ${inner}`
      }
      return seg
    })
  const deduped: string[] = []
  for (const p of parts) {
    if (deduped[deduped.length - 1] !== p) deduped.push(p)
  }
  return deduped.join(' → ')
}

export const TerminalToolbar: React.FC<Props> = React.memo(({
  session,
  autocompleteEnabled,
  showSearch,
  showSftp,
  rightDrawer,
  runningTunnelCount = 0,
  proxyStatus = null,
  proxyBusy = false,
  onToggleProxy,
  onReconnect,
  onToggleAutocomplete,
  onToggleSearch,
  onToggleSftp,
  onToggleRightDrawer,
  onOpenTunnels,
  onOpenOps,
  onOpenSetip,
}) => {
  const statusColor =
    session.status === 'connected'
      ? 'bg-emerald-400'
      : session.status === 'connecting'
      ? 'bg-amber-400 animate-pulse'
      : 'bg-rose-400'
  const viaBadge = formatViaBadge(session.viaSummary)

  return (
    <div className="ag-term-toolbar h-9 px-2.5 border-b border-ag-border bg-ag-sidebar flex items-center justify-between gap-2 text-xs shrink-0">
      <div className="flex items-center gap-2 min-w-0 flex-1 overflow-hidden">
        <span className={`w-2 h-2 rounded-full shrink-0 ${statusColor}`} />
        <span className="font-mono text-ag-text truncate">
          {session.username}@{session.host}:{session.port}
        </span>
        {viaBadge && (
          <span className="hidden md:inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded bg-amber-500/[0.12] text-amber-300 border border-amber-500/20 truncate max-w-[240px]">
            <Waypoints className="w-3 h-3 shrink-0" />
            {viaBadge}
          </span>
        )}
      </div>

      <div className="flex items-center gap-0.5 shrink-0">
        {(session.status === 'disconnected' || session.status === 'error') && (
          <button
            onClick={() => onReconnect(session.serverId, session.sessionId)}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-accent/15 text-ag-accent hover:bg-ag-accent/25 border border-ag-accent/35 transition mr-1"
          >
            <RefreshCw className="w-3 h-3" />
            重新连接
          </button>
        )}

        <button
          onClick={onToggleAutocomplete}
          title="智能命令补齐"
          className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition ${
            autocompleteEnabled
              ? 'bg-ag-accent/15 border-ag-accent/35 text-ag-accent'
              : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
          }`}
        >
          <Sparkles className="w-3.5 h-3.5" />
          <span className="ag-tb-label">补齐{autocompleteEnabled ? '开' : '关'}</span>
        </button>

        <button
          onClick={onToggleSearch}
          title={`搜索终端 (${isMacPlatform() ? '⌘F' : 'Ctrl+F'})`}
          className={`p-1.5 rounded-md transition ${
            showSearch ? 'bg-ag-hover text-ag-text' : 'text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
          }`}
        >
          <Search className="w-3.5 h-3.5" />
        </button>

        <span className="w-px h-3.5 bg-ag-border mx-0.5" aria-hidden="true" />

        {onToggleProxy && (
          <button
            type="button"
            onClick={onToggleProxy}
            disabled={session.status !== 'connected' || proxyBusy}
            title="会话代理"
            className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition disabled:opacity-40 ${
              proxyStatus?.enabled
                ? 'bg-ag-accent/15 border-ag-accent/35 text-ag-accent hover:bg-ag-accent/25'
                : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
            }`}
          >
            {proxyBusy ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Zap className="w-3.5 h-3.5" />
            )}
            <span className={`ag-tb-label ${proxyStatus?.enabled ? 'font-mono' : ''}`}>
              {formatSessionProxyPillLabel(proxyStatus)}
            </span>
          </button>
        )}

        {onOpenTunnels && (
          <button
            onClick={() => onOpenTunnels(session.serverId)}
            title="隧道"
            className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition ${
              runningTunnelCount > 0
                ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-400 hover:bg-emerald-500/25'
                : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
            }`}
          >
            <Waypoints className="w-3.5 h-3.5" />
            <span className="ag-tb-label">{runningTunnelCount > 0 ? `隧道 (${runningTunnelCount})` : '隧道'}</span>
          </button>
        )}

        {onOpenOps && (
          <button
            onClick={onOpenOps}
            disabled={session.status !== 'connected'}
            title="运维"
            className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md border border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70 transition disabled:opacity-40"
          >
            <Activity className="w-3.5 h-3.5" />
            <span className="ag-tb-label">运维</span>
          </button>
        )}

        {onOpenSetip && (
          <button
            onClick={onOpenSetip}
            disabled={session.status !== 'connected'}
            title="区域限制"
            className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md border border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70 transition disabled:opacity-40"
          >
            <Shield className="w-3.5 h-3.5" />
            <span className="ag-tb-label">区域限制</span>
          </button>
        )}

        <span className="w-px h-3.5 bg-ag-border mx-0.5" aria-hidden="true" />

        <button
          onClick={onToggleSftp}
          title="文件管理"
          className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition ${
            showSftp
              ? 'bg-ag-accent/15 border-ag-accent/35 text-ag-accent'
              : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
          }`}
        >
          <FolderTree className="w-3.5 h-3.5" />
          <span className="ag-tb-label">SFTP</span>
        </button>

        <button
          onClick={() => onToggleRightDrawer('shortcuts')}
          title="快捷命令"
          className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition ${
            rightDrawer === 'shortcuts'
              ? 'bg-ag-accent/15 border-ag-accent/35 text-ag-accent'
              : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
          }`}
        >
          <Bookmark className="w-3.5 h-3.5" />
          <span className="ag-tb-label">快捷</span>
        </button>

        <button
          onClick={() => onToggleRightDrawer('history')}
          title="命令记录"
          className={`inline-flex items-center gap-1 px-1.5 py-1 rounded-md border transition ${
            rightDrawer === 'history'
              ? 'bg-ag-accent/15 border-ag-accent/35 text-ag-accent'
              : 'border-transparent text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
          }`}
        >
          <History className="w-3.5 h-3.5" />
          <span className="ag-tb-label">记录</span>
        </button>
      </div>
    </div>
  )
})
