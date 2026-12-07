import React, { useState } from 'react'
import type { ServerView, TunnelMode, TunnelRule } from '../../types'
import { NumericInput } from '../../shared/NumericInput'
import { formatTunnelModeLabel } from './useTunnelsSlice'

interface Props {
  initial: TunnelRule
  servers: ServerView[]
  saving: boolean
  onCancel: () => void
  onSubmit: (rule: TunnelRule) => Promise<boolean>
}

const MODES: TunnelMode[] = ['local', 'remote', 'dynamic']

export const TunnelEditorForm: React.FC<Props> = ({ initial, servers, saving, onCancel, onSubmit }) => {
  const [draft, setDraft] = useState<TunnelRule>(initial)

  const handleModeChange = (mode: TunnelMode) => {
    setDraft((prev) => ({
      ...prev,
      mode,
      listenPort: mode === 'remote' && prev.listenPort === 0 ? 8080 : prev.listenPort,
      targetHost: mode === 'dynamic' ? '' : prev.targetHost || '127.0.0.1',
      targetPort: mode === 'dynamic' ? 0 : prev.targetPort || 80,
    }))
  }

  return (
    <form
      className="rounded-xl bg-[#0d1017] border border-indigo-500/35 p-4 space-y-3.5"
      onSubmit={(e) => {
        e.preventDefault()
        void onSubmit(draft)
      }}
    >
      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs text-ag-muted mb-1">服务器</label>
          <select
            value={draft.serverId}
            onChange={(e) => setDraft({ ...draft, serverId: e.target.value })}
            className="ag-input py-1.5 text-xs"
          >
            <option value="">选择服务器</option>
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.host})
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs text-ag-muted mb-1">名称</label>
          <input
            value={draft.name}
            onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            placeholder="可选"
            className="ag-input py-1.5 text-xs"
          />
        </div>
      </div>

      <div>
        <label className="block text-xs text-ag-muted mb-1">模式</label>
        <div className="grid grid-cols-3 gap-1.5">
          {MODES.map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => handleModeChange(m)}
              className={`py-1.5 rounded-lg text-xs font-medium border transition ${
                draft.mode === m
                  ? 'bg-indigo-500/20 border-indigo-500/45 text-indigo-200'
                  : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text'
              }`}
            >
              {formatTunnelModeLabel(m)}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label className="block text-xs text-ag-muted mb-1">监听地址</label>
          <input
            value={draft.bindHost}
            onChange={(e) => setDraft({ ...draft, bindHost: e.target.value })}
            placeholder="127.0.0.1"
            className="ag-input py-1.5 text-xs font-mono"
          />
        </div>
        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="block text-xs text-ag-muted">监听端口</label>
            {draft.mode !== 'remote' && (
              <button
                type="button"
                onClick={() => setDraft({ ...draft, listenPort: 0 })}
                className={`text-[10px] px-1.5 py-0.5 rounded border transition ${
                  draft.listenPort === 0
                    ? 'bg-indigo-500/20 border-indigo-500/45 text-indigo-200'
                    : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text'
                }`}
              >
                随机
              </button>
            )}
          </div>
          <NumericInput
            min={draft.mode === 'remote' ? 1 : 0}
            max={65535}
            fallback={draft.mode === 'remote' ? 8080 : 0}
            value={draft.listenPort}
            onChange={(listenPort) => setDraft({ ...draft, listenPort })}
            className="ag-input py-1.5 text-xs font-mono"
          />
        </div>
      </div>

      {draft.mode !== 'dynamic' && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-ag-muted mb-1">目标地址</label>
            <input
              value={draft.targetHost}
              onChange={(e) => setDraft({ ...draft, targetHost: e.target.value })}
              placeholder="127.0.0.1"
              className="ag-input py-1.5 text-xs font-mono"
            />
          </div>
          <div>
            <label className="block text-xs text-ag-muted mb-1">目标端口</label>
            <NumericInput
              min={1}
              max={65535}
              fallback={80}
              value={draft.targetPort || 80}
              onChange={(targetPort) => setDraft({ ...draft, targetPort })}
              className="ag-input py-1.5 text-xs font-mono"
            />
          </div>
        </div>
      )}

      <div className="flex items-center justify-between pt-1">
        <label className="inline-flex items-center gap-2 text-xs text-ag-text cursor-pointer">
          <input
            type="checkbox"
            checked={draft.autoStart}
            onChange={(e) => setDraft({ ...draft, autoStart: e.target.checked })}
            className="w-4 h-4 accent-indigo-500"
          />
          <span>自动开启</span>
        </label>
        <div className="flex items-center gap-2">
          <button type="button" disabled={saving} onClick={onCancel} className="ag-btn-ghost text-xs py-1.5 px-3">
            取消
          </button>
          <button type="submit" disabled={saving} className="ag-btn-primary text-xs py-1.5 px-3.5">
            保存
          </button>
        </div>
      </div>
    </form>
  )
}
