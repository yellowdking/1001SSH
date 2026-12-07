import React from 'react'
import type { ServerSaveRequest } from '../../types'
import { NumericInput } from '../../shared/NumericInput'

interface Props {
  form: ServerSaveRequest
  defaultKeepAliveSeconds?: number
  onChange: (next: ServerSaveRequest) => void
}

export const ServerAdvancedTab: React.FC<Props> = ({ form, defaultKeepAliveSeconds = 30, onChange }) => (
  <div className="space-y-4">
    <div className="grid grid-cols-2 gap-3.5">
      <div>
        <label className="block text-xs text-ag-muted mb-1.5">连接超时</label>
        <NumericInput
          min={5}
          max={120}
          fallback={15}
          className="ag-input font-mono"
          value={form.timeoutSeconds}
          onChange={(timeoutSeconds) => onChange({ ...form, timeoutSeconds })}
        />
      </div>
      <div>
        <label className="block text-xs text-ag-muted mb-1.5">心跳间隔</label>
        <NumericInput
          min={5}
          max={300}
          fallback={defaultKeepAliveSeconds > 0 ? defaultKeepAliveSeconds : 30}
          className="ag-input font-mono"
          value={form.keepAliveSeconds}
          onChange={(keepAliveSeconds) => onChange({ ...form, keepAliveSeconds })}
        />
      </div>
    </div>
    <div>
      <label className="block text-xs text-ag-muted mb-1.5">默认远程目录</label>
      <input
        className="ag-input font-mono"
        placeholder="/var/www 或 /opt/app"
        value={form.defaultRemotePath}
        onChange={(e) => onChange({ ...form, defaultRemotePath: e.target.value })}
      />
    </div>
    <div>
      <label className="block text-xs text-ag-muted mb-1.5">启动命令</label>
      <input
        className="ag-input font-mono"
        placeholder="例如：cd /srv/app && ls -la"
        value={form.startupCommand}
        onChange={(e) => onChange({ ...form, startupCommand: e.target.value })}
      />
    </div>
    <div className="rounded-xl bg-[#0d1017] border border-ag-border p-3 space-y-2.5">
      <label className="flex items-center justify-between cursor-pointer">
        <span className="text-xs text-ag-text">tmux 自动续接</span>
        <input
          type="checkbox"
          checked={form.tmuxAutoAttach}
          onChange={(e) => onChange({ ...form, tmuxAutoAttach: e.target.checked })}
          className="w-4 h-4 accent-indigo-500 shrink-0"
        />
      </label>
      {form.tmuxAutoAttach && (
        <input
          className="ag-input font-mono py-1.5 text-xs"
          placeholder="gssh"
          maxLength={32}
          value={form.tmuxSessionName}
          onChange={(e) => onChange({ ...form, tmuxSessionName: e.target.value })}
        />
      )}
    </div>
    <div>
      <label className="block text-xs text-ag-muted mb-1.5">备注</label>
      <textarea
        rows={2}
        className="ag-input"
        placeholder="机房位置、用途说明..."
        value={form.notes}
        onChange={(e) => onChange({ ...form, notes: e.target.value })}
      />
    </div>
  </div>
)
