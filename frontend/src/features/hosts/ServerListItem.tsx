import React from 'react'
import { Activity, Edit3, Globe, KeyRound, Lock, Trash2, Waypoints } from 'lucide-react'
import type { ServerLatencyResult, ServerView } from '../../types'
import { formatLatencyBadge } from './useHostsSlice'
import { hasKnownOsIcon, OsIcon } from './OsIcon'

export function formatAuthTypeBadge(authType: ServerView['authType']): { label: string; kind: 'key' | 'password' | 'both' } {
  switch (authType) {
    case 'key':
      return { label: '密钥', kind: 'key' }
    case 'both':
      return { label: '密钥+密码', kind: 'both' }
    default:
      return { label: '密码', kind: 'password' }
  }
}

interface Props {
  server: ServerView
  isLive: boolean
  latency?: ServerLatencyResult
  probing?: boolean
  onConnect: (srv: ServerView) => void
  onEdit: (srv: ServerView) => void
  onDelete: (srv: ServerView) => void
  onOpenTunnels?: (serverId: string) => void
  onProbe?: (serverId: string) => void
}

export const ServerListItem: React.FC<Props> = React.memo(({
  server,
  isLive,
  latency,
  probing = false,
  onConnect,
  onEdit,
  onDelete,
  onOpenTunnels,
  onProbe,
}) => {
  const hasProxy = server.proxy?.type && server.proxy.type !== 'none'
  const hasJump = server.jumpHost?.mode && server.jumpHost.mode !== 'none'
  const authBadge = formatAuthTypeBadge(server.authType)
  const latencyLabel = formatLatencyBadge(latency)
  const hasKnownOs = hasKnownOsIcon(server.detectedOs)

  return (
    <div
      role="button"
      tabIndex={0}
      aria-label={`连接服务器 ${server.name} (${server.username}@${server.host}:${server.port})`}
      onClick={() => onConnect(server)}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget) return
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onConnect(server)
        }
      }}
      className="group relative rounded-xl px-2.5 py-2.5 bg-transparent hover:bg-ag-panel/90 border border-transparent hover:border-ag-border focus:outline-none focus-visible:bg-ag-panel/90 focus-visible:border-ag-accent/50 focus-visible:ring-1 focus-visible:ring-ag-accent/40 transition cursor-pointer"
    >
      <div className="flex items-start justify-between gap-1.5">
        <div className="flex items-start gap-2.5 min-w-0 flex-1">
          <span className="relative mt-0.5 shrink-0 inline-flex">
            <OsIcon
              osId={server.detectedOs}
              fallbackBg={server.color || undefined}
              className="w-8 h-8 rounded-[9px]"
              iconClassName="w-[18px] h-[18px]"
            />
            {server.color && hasKnownOs && (
              <span
                className="absolute -bottom-0.5 -right-0.5 w-2 h-2 rounded-full ring-[1.5px] ring-ag-sidebar"
                style={{ backgroundColor: server.color }}
                aria-hidden="true"
              />
            )}
          </span>
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5 min-w-0">
              <div className="text-[13px] font-medium text-ag-text truncate leading-snug">{server.name}</div>
              {isLive && (
                <span
                  className="w-1.5 h-1.5 rounded-full bg-emerald-400 shadow-[0_0_6px_rgba(52,211,153,0.85)] shrink-0"
                  aria-label="已连接"
                />
              )}
              {latencyLabel && (
                <span
                  className={`text-[10px] font-mono px-1.5 py-0.5 rounded border shrink-0 leading-none ${
                    latency?.reachable
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/25'
                      : 'bg-amber-500/15 text-amber-300 border-amber-500/25'
                  }`}
                >
                  {latencyLabel}
                </span>
              )}
            </div>
            <div className="text-[11px] font-mono text-ag-muted truncate mt-0.5">
              {server.username}@{server.host}:{server.port}
            </div>
            <div className="flex flex-wrap items-center gap-1 mt-1.5">
              {authBadge.kind === 'key' && (
                <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-md bg-ag-elevated/80 text-ag-muted border border-ag-border/80">
                  <KeyRound className="w-2.5 h-2.5 text-ag-accent" />
                  {authBadge.label}
                </span>
              )}
              {authBadge.kind === 'password' && (
                <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-md bg-ag-elevated/80 text-ag-muted border border-ag-border/80">
                  <Lock className="w-2.5 h-2.5 text-emerald-400" />
                  {authBadge.label}
                </span>
              )}
              {authBadge.kind === 'both' && (
                <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-md bg-ag-elevated/80 text-ag-muted border border-ag-border/80">
                  <KeyRound className="w-2.5 h-2.5 text-violet-400" />
                  {authBadge.label}
                </span>
              )}
              {hasProxy && (
                <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-md bg-ag-elevated/80 text-ag-muted border border-ag-border/80">
                  <Globe className="w-2.5 h-2.5 text-sky-400" />
                  代理
                </span>
              )}
              {hasJump && (
                <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded-md bg-ag-elevated/80 text-ag-muted border border-ag-border/80">
                  <Waypoints className="w-2.5 h-2.5 text-amber-400" />
                  跳板
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-0.5 opacity-0 group-hover:opacity-100 group-focus-within:opacity-100 transition shrink-0">
          {onProbe && (
            <button
              type="button"
              disabled={probing}
              onClick={(e) => {
                e.stopPropagation()
                onProbe(server.id)
              }}
              title="测速"
              aria-label={`测速 ${server.name}`}
              className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-emerald-300 disabled:opacity-40"
            >
              <Activity className={`w-3.5 h-3.5 ${probing ? 'animate-pulse text-emerald-400' : ''}`} />
            </button>
          )}
          {onOpenTunnels && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation()
                onOpenTunnels(server.id)
              }}
              title="隧道"
              aria-label={`隧道 ${server.name}`}
              className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-indigo-300"
            >
              <Waypoints className="w-3.5 h-3.5" />
            </button>
          )}
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation()
              onEdit(server)
            }}
            title="编辑服务器"
            aria-label={`编辑服务器 ${server.name}`}
            className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text"
          >
            <Edit3 className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation()
              onDelete(server)
            }}
            title="删除服务器"
            aria-label={`删除服务器 ${server.name}`}
            className="p-1 rounded hover:bg-rose-500/20 text-ag-muted hover:text-rose-400"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  )
})
