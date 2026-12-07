import React from 'react'
import { Activity, Copy, RefreshCw, Trash2 } from 'lucide-react'
import {
  formatDiagnosticBadge,
  formatDiagnosticLine,
  recentDiagnostics,
  useDiagnosticsSlice,
} from './useDiagnosticsSlice'

export const DiagnosticsSection: React.FC<{ onToast: (msg: string, type?: 'info' | 'error') => void }> = ({ onToast }) => {
  const { summary, busy, refresh, copy, clear } = useDiagnosticsSlice(onToast)
  const items = recentDiagnostics(summary)

  return (
    <section className="space-y-2.5">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 uppercase tracking-wider">
          <Activity className="w-3.5 h-3.5" />运行诊断
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-[11px] px-2 py-0.5 rounded border bg-ag-elevated text-ag-muted border-ag-border">
            {formatDiagnosticBadge(summary)}
          </span>
          <button type="button" disabled={busy} onClick={() => void refresh()} title="刷新" className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text">
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
          </button>
          <button type="button" disabled={busy || items.length === 0} onClick={() => void copy()} title="复制" className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40">
            <Copy className="w-3.5 h-3.5" />
          </button>
          <button type="button" disabled={busy || items.length === 0} onClick={() => void clear()} title="清空" className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-rose-300 disabled:opacity-40">
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
      {items.length > 0 && (
        <ul className="rounded-xl bg-[#0d1017] border border-ag-border p-2.5 max-h-32 overflow-y-auto space-y-0.5 font-mono text-[11px] text-ag-muted">
          {items.map((e) => (
            <li key={e.seq} className={e.level === 'error' ? 'text-rose-300' : undefined}>
              {formatDiagnosticLine(e)}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
