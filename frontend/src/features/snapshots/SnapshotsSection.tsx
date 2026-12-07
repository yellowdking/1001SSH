import React from 'react'
import { History, Plus, RefreshCw, RotateCcw, Trash2 } from 'lucide-react'
import type { VaultSnapshotInfo } from '../../types'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { formatSnapshotMeta, useSnapshotsSlice } from './useSnapshotsSlice'

interface Props {
  onRestored: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const SnapshotsSection: React.FC<Props> = ({ onRestored, onToast }) => {
  const { snapshots, busy, refresh, create, restore, remove } = useSnapshotsSlice(onRestored, onToast)
  const { confirm, dialogNode } = useActionDialogs()

  const handleRestore = async (s: VaultSnapshotInfo) => {
    const ok = await confirm({
      title: '恢复快照',
      message: `确定恢复至快照（${formatSnapshotMeta(s)}）吗？`,
      confirmLabel: '恢复',
    })
    if (ok) await restore(s.id)
  }

  const handleDelete = async (s: VaultSnapshotInfo) => {
    const ok = await confirm({
      title: '删除快照',
      message: `确定删除快照（${formatSnapshotMeta(s)}）吗？`,
      confirmLabel: '删除',
      danger: true,
    })
    if (ok) await remove(s.id)
  }

  return (
    <section className="space-y-2.5">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-amber-300 uppercase tracking-wider">
          <History className="w-3.5 h-3.5" />
          本地快照
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            onClick={() => void refresh()}
            title="刷新"
            className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void create()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-200 text-xs font-medium transition disabled:opacity-40"
          >
            <Plus className="w-3.5 h-3.5" />
            创建快照
          </button>
        </div>
      </div>

      {snapshots.length === 0 ? (
        <div className="rounded-xl bg-[#0d1017] border border-ag-border px-3 py-3 text-xs text-ag-subtle text-center">
          暂无快照
        </div>
      ) : (
        <div className="rounded-xl bg-[#0d1017] border border-ag-border divide-y divide-ag-border/70 max-h-44 overflow-y-auto">
          {snapshots.map((s) => (
            <div key={s.id} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
              <div className="min-w-0 flex-1 flex items-center gap-2">
                <span className="font-mono text-[11px] text-ag-text truncate">{formatSnapshotMeta(s)}</span>
                {s.reason && (
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-ag-elevated text-ag-muted border border-ag-border truncate max-w-[120px]">
                    {s.reason}
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRestore(s)}
                  className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/30 text-indigo-200 text-[11px] transition disabled:opacity-40"
                >
                  <RotateCcw className="w-3 h-3" />
                  恢复
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleDelete(s)}
                  title="删除"
                  className="p-1 rounded hover:bg-rose-500/20 text-ag-muted hover:text-rose-400 disabled:opacity-40"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
      {dialogNode}
    </section>
  )
}
