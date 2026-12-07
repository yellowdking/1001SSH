import React, { useState } from 'react'
import { Copy, Edit3, Play, Plus, RefreshCw, Square, Trash2, Waypoints, X } from 'lucide-react'
import type { ServerView, TunnelRule, TunnelView } from '../../types'
import { ModalShell } from '../../shared/ModalShell'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { copyToClipboard } from '../../shared/utils/errors'
import { formatBytes } from '../terminal/autocomplete'
import { TunnelEditorForm } from './TunnelEditorForm'
import {
  formatTunnelCopyAddr,
  formatTunnelModeLabel,
  formatTunnelRoute,
  formatTunnelStatusLabel,
  makeDefaultTunnelRule,
  ruleFromTunnelView,
  useTunnelsSlice,
} from './useTunnelsSlice'

interface Props {
  open: boolean
  servers: ServerView[]
  initialServerId?: string
  tunnels?: TunnelView[]
  onTunnelsChange?: (updater: TunnelView[] | ((prev: TunnelView[]) => TunnelView[])) => void
  onClose: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const TunnelModal: React.FC<Props> = ({
  open,
  servers,
  initialServerId = '',
  tunnels: externalTunnels,
  onTunnelsChange,
  onClose,
  onToast,
}) => {
  const {
    visibleTunnels,
    filterServerId,
    setFilterServerId,
    loading,
    busyId,
    refresh,
    saveRule,
    deleteRule,
    toggleRun,
    toggleAutoStart,
  } = useTunnelsSlice(open, initialServerId, onToast, externalTunnels, onTunnelsChange)
  const [editing, setEditing] = useState<TunnelRule | null>(null)
  const { confirm, dialogNode } = useActionDialogs()

  const handleNew = () => {
    const defaultSrv = filterServerId || servers[0]?.id || ''
    setEditing(makeDefaultTunnelRule(defaultSrv))
  }

  const handleEdit = (t: TunnelView) => {
    setEditing(ruleFromTunnelView(t))
  }

  const handleDelete = async (t: TunnelView) => {
    const label = t.name || formatTunnelRoute(t)
    const ok = await confirm({
      title: '删除隧道',
      message: `确定删除隧道 "${label}" 吗？`,
      confirmLabel: '删除',
      danger: true,
    })
    if (ok) await deleteRule(t.id)
  }

  return (
    <>
      <ModalShell open={open} onClose={onClose}>
        <div className="w-full max-w-2xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[85vh]">
          <div className="px-5 py-3.5 border-b border-ag-border flex items-center justify-between gap-3 bg-[#11151f]">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-300 shrink-0">
                <Waypoints className="w-4 h-4" />
              </div>
              <h2 className="text-sm font-semibold text-ag-text">隧道</h2>
              <select
                value={filterServerId}
                onChange={(e) => setFilterServerId(e.target.value)}
                className="rounded-lg bg-[#0d1017] border border-ag-border px-2.5 py-1 text-xs text-ag-text focus:outline-none focus:border-indigo-500/60 max-w-[180px]"
              >
                <option value="">全部</option>
                {servers.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => void refresh()}
                disabled={loading}
                title="刷新"
                className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
              <button
                type="button"
                onClick={handleNew}
                disabled={servers.length === 0}
                className="ag-btn-primary text-xs py-1.5 px-2.5"
              >
                <Plus className="w-3.5 h-3.5" />
                新建
              </button>
              <button
                type="button"
                onClick={onClose}
                aria-label="关闭隧道窗口"
                className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-4 space-y-3">
            {editing && (
              <TunnelEditorForm
                initial={editing}
                servers={servers}
                saving={busyId !== null}
                onCancel={() => setEditing(null)}
                onSubmit={async (draft) => {
                  const ok = await saveRule(draft)
                  if (ok) setEditing(null)
                  return ok
                }}
              />
            )}

            {visibleTunnels.length === 0 ? (
              <div className="py-12 text-center text-xs text-ag-subtle">暂无隧道</div>
            ) : (
              visibleTunnels.map((t) => {
                const isBusy = busyId === t.id
                const isRunning = t.status === 'running'
                const statusCls =
                  t.status === 'running'
                    ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                    : t.status === 'error'
                    ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                    : 'bg-ag-elevated text-ag-muted border-ag-border'

                return (
                  <div
                    key={t.id}
                    className="rounded-xl bg-[#0d1017] border border-ag-border px-3.5 py-2.5 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="text-xs font-medium text-ag-text truncate">
                          {t.name || formatTunnelRoute(t)}
                        </span>
                        {t.serverName && (
                          <span className="text-[10px] px-1.5 py-0.5 rounded bg-ag-elevated text-ag-muted border border-ag-border">
                            {t.serverName}
                          </span>
                        )}
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25">
                          {formatTunnelModeLabel(t.mode)}
                        </span>
                        <span className={`text-[10px] px-1.5 py-0.5 rounded border ${statusCls}`}>
                          {formatTunnelStatusLabel(t.status)}
                        </span>
                      </div>
                      <div className="flex items-center gap-2 text-[11px] font-mono text-ag-muted flex-wrap">
                        <span className="truncate">{formatTunnelRoute(t)}</span>
                        {t.listenAddr && !t.listenAddr.endsWith(':0') && (
                          <button
                            type="button"
                            onClick={() => {
                              const addr = formatTunnelCopyAddr(t)
                              if (addr) {
                                void copyToClipboard(addr)
                                onToast('已复制')
                              }
                            }}
                            title="复制地址"
                            className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-ag-elevated hover:bg-ag-hover border border-ag-border text-[10px] text-ag-muted hover:text-ag-text transition font-sans"
                          >
                            <Copy className="w-2.5 h-2.5" />
                            复制
                          </button>
                        )}
                        {isRunning && (
                          <span className="text-[10px] text-emerald-300/90">
                            连接 {t.activeConns} · ↑{formatBytes(t.bytesTx)} ↓{formatBytes(t.bytesRx)}
                          </span>
                        )}
                      </div>
                      {t.status === 'error' && t.lastError && (
                        <div className="text-[11px] text-rose-300 truncate">{t.lastError}</div>
                      )}
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void toggleAutoStart(t)}
                        className={`px-2 py-1 rounded-md text-[11px] border transition ${
                          t.autoStart
                            ? 'bg-cyan-500/15 border-cyan-500/35 text-cyan-300'
                            : 'bg-transparent border-ag-border text-ag-subtle hover:text-ag-muted'
                        }`}
                      >
                        自动开启
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void toggleRun(t)}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium border transition ${
                          isRunning
                            ? 'bg-amber-500/15 border-amber-500/35 text-amber-200 hover:bg-amber-500/25'
                            : 'bg-emerald-500/15 border-emerald-500/35 text-emerald-200 hover:bg-emerald-500/25'
                        }`}
                      >
                        {isRunning ? <Square className="w-3 h-3" /> : <Play className="w-3 h-3" />}
                        {isRunning ? '停止' : '启动'}
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleEdit(t)}
                        title="编辑"
                        className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => void handleDelete(t)}
                        title="删除"
                        className="p-1.5 rounded-md hover:bg-rose-500/20 text-ag-muted hover:text-rose-400 disabled:opacity-40"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )
              })
            )}
          </div>
        </div>
      </ModalShell>
      {dialogNode}
    </>
  )
}
