import React, { useEffect, useMemo, useState } from 'react'
import { CheckSquare, ChevronDown, ChevronRight, Loader2, Play, Square, TerminalSquare, X } from 'lucide-react'
import type { BatchExecResult, BuiltinTemplate, CommandShortcut, ServerView } from '../../types'
import { api } from '../../wailsApi'
import { ModalShell } from '../../shared/ModalShell'
import {
  extractServerGroups,
  formatBatchResultBadge,
  selectGroupServers,
  toggleServerSelection,
} from './useBatchSlice'

interface Props {
  open: boolean
  servers: ServerView[]
  shortcuts?: CommandShortcut[]
  initialCommand?: string
  running: boolean
  results: BatchExecResult[]
  onRun: (serverIds: string[], command: string) => Promise<void>
  onClose: () => void
}

export const BatchExecModal: React.FC<Props> = ({
  open,
  servers,
  shortcuts = [],
  initialCommand = '',
  running,
  results,
  onRun,
  onClose,
}) => {
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [command, setCommand] = useState(initialCommand)
  const [templates, setTemplates] = useState<BuiltinTemplate[]>([])
  const [expanded, setExpanded] = useState<Record<string, boolean>>({})

  useEffect(() => {
    if (!open) return
    setSelectedIds((prev) => prev.filter((id) => servers.some((s) => s.id === id)))
  }, [open, servers])

  useEffect(() => {
    if (!open) return
    if (initialCommand) {
      setCommand(initialCommand)
    }
    let cancelled = false
    void api
      .listOpsTemplates()
      .then((list) => {
        if (!cancelled) setTemplates(list || [])
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [open, initialCommand])

  useEffect(() => {
    if (results.length === 0) return
    const next: Record<string, boolean> = {}
    for (const r of results) {
      next[r.serverId] = true
    }
    setExpanded(next)
  }, [results])

  const groups = useMemo(() => extractServerGroups(servers), [servers])
  const allSelected = servers.length > 0 && selectedIds.length === servers.length

  const handleToggleAll = () => {
    if (allSelected) setSelectedIds([])
    else setSelectedIds(servers.map((s) => s.id))
  }

  const handleSelectGroup = (group: string) => {
    const groupIds = selectGroupServers(servers, group)
    const allInGroupSelected = groupIds.every((id) => selectedIds.includes(id))
    if (allInGroupSelected) {
      setSelectedIds((prev) => prev.filter((id) => !groupIds.includes(id)))
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...groupIds])))
    }
  }

  return (
    <ModalShell open={open} onClose={() => { if (!running) onClose() }}>
      <div className="w-full max-w-2xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[86vh]">
        <div className="px-5 py-3.5 border-b border-ag-border flex items-center justify-between bg-[#11151f]">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-violet-500/15 border border-violet-500/30 flex items-center justify-center text-violet-300">
              <TerminalSquare className="w-4 h-4" />
            </div>
            <h2 className="text-sm font-semibold text-ag-text">批量执行</h2>
          </div>
          <button
            type="button"
            disabled={running}
            onClick={onClose}
            aria-label="关闭批量执行"
            className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3.5">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-1.5 flex-wrap">
                <button
                  type="button"
                  onClick={handleToggleAll}
                  disabled={servers.length === 0 || running}
                  className={`px-2 py-0.5 rounded-md text-xs border transition ${
                    allSelected
                      ? 'bg-indigo-500/20 border-indigo-500/40 text-indigo-200'
                      : 'bg-[#0d1017] border-ag-border text-ag-muted hover:text-ag-text'
                  }`}
                >
                  全选
                </button>
                {groups.map((g) => (
                  <button
                    key={g}
                    type="button"
                    disabled={running}
                    onClick={() => handleSelectGroup(g)}
                    className="px-2 py-0.5 rounded-md text-xs bg-[#0d1017] border border-ag-border text-ag-muted hover:text-ag-text transition"
                  >
                    {g}
                  </button>
                ))}
              </div>
              <span className="text-[11px] text-ag-muted">
                {selectedIds.length} / {servers.length}
              </span>
            </div>

            {servers.length === 0 ? (
              <div className="py-6 text-center text-xs text-ag-subtle">暂无服务器</div>
            ) : (
              <div className="grid grid-cols-2 gap-1.5 max-h-36 overflow-y-auto rounded-xl bg-[#0d1017] border border-ag-border p-2">
                {servers.map((s) => {
                  const checked = selectedIds.includes(s.id)
                  return (
                    <button
                      key={s.id}
                      type="button"
                      disabled={running}
                      onClick={() => setSelectedIds((prev) => toggleServerSelection(prev, s.id))}
                      className={`flex items-center gap-2 px-2.5 py-1.5 rounded-lg text-left text-xs border transition ${
                        checked
                          ? 'bg-indigo-500/15 border-indigo-500/35 text-ag-text'
                          : 'bg-transparent border-transparent text-ag-muted hover:bg-ag-elevated'
                      }`}
                    >
                      {checked ? (
                        <CheckSquare className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                      ) : (
                        <Square className="w-3.5 h-3.5 text-ag-subtle shrink-0" />
                      )}
                      <span className="truncate font-medium">{s.name}</span>
                      <span className="text-[10px] font-mono text-ag-subtle truncate ml-auto">{s.host}</span>
                    </button>
                  )
                })}
              </div>
            )}
          </div>

          <div className="space-y-2">
            {(shortcuts.length > 0 || templates.length > 0) && (
              <div className="flex items-center justify-end">
                <select
                  value=""
                  disabled={running}
                  onChange={(e) => {
                    const val = e.target.value
                    if (!val) return
                    if (val.startsWith('sc:')) {
                      const sc = shortcuts.find((s) => s.id === val.slice(3))
                      if (sc) setCommand(sc.command)
                    } else if (val.startsWith('tpl:')) {
                      const tpl = templates.find((t) => t.id === val.slice(4))
                      if (tpl) setCommand(tpl.command)
                    }
                  }}
                  className="rounded-lg bg-[#0d1017] border border-ag-border px-2.5 py-1 text-xs text-ag-muted hover:text-ag-text focus:outline-none focus:border-indigo-500/60 max-w-[240px]"
                >
                  <option value="">选择快捷 / 模板</option>
                  {shortcuts.length > 0 && (
                    <optgroup label="快捷命令">
                      {shortcuts.map((sc) => (
                        <option key={sc.id} value={`sc:${sc.id}`}>
                          {sc.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                  {templates.length > 0 && (
                    <optgroup label="运维模板">
                      {templates.map((tpl) => (
                        <option key={tpl.id} value={`tpl:${tpl.id}`}>
                          {tpl.name}
                        </option>
                      ))}
                    </optgroup>
                  )}
                </select>
              </div>
            )}
            <form
              className="flex items-start gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                if (running || selectedIds.length === 0 || !command.trim()) return
                void onRun(selectedIds, command)
              }}
            >
              <textarea
                rows={2}
                value={command}
                onChange={(e) => setCommand(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault()
                    if (!running && selectedIds.length > 0 && command.trim()) {
                      void onRun(selectedIds, command)
                    }
                  }
                }}
                placeholder="输入命令..."
                className="ag-input font-mono text-xs flex-1 py-1.5"
              />
              <button
                type="submit"
                disabled={running || selectedIds.length === 0 || !command.trim()}
                className="ag-btn-primary text-xs py-2 px-4 shrink-0"
              >
                {running ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                执行
              </button>
            </form>
          </div>

          {results.length > 0 && (
            <div className="space-y-2 pt-1">
              {results.map((r) => {
                const isExp = Boolean(expanded[r.serverId])
                const text = [r.output?.trimEnd(), r.error?.trim()].filter(Boolean).join('\n')
                return (
                  <div
                    key={r.serverId}
                    className="rounded-xl bg-[#0d1017] border border-ag-border overflow-hidden"
                  >
                    <button
                      type="button"
                      onClick={() => setExpanded((prev) => ({ ...prev, [r.serverId]: !prev[r.serverId] }))}
                      className="w-full px-3 py-2 flex items-center justify-between gap-2 text-xs hover:bg-ag-elevated/60 transition"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        {isExp ? (
                          <ChevronDown className="w-3.5 h-3.5 text-ag-subtle shrink-0" />
                        ) : (
                          <ChevronRight className="w-3.5 h-3.5 text-ag-subtle shrink-0" />
                        )}
                        <span className="font-medium text-ag-text truncate">{r.serverName || r.serverId}</span>
                        {r.host && <span className="text-[11px] font-mono text-ag-subtle truncate">{r.host}</span>}
                      </div>
                      <span
                        className={`text-[11px] px-2 py-0.5 rounded border shrink-0 ${
                          r.ok
                            ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                            : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                        }`}
                      >
                        {formatBatchResultBadge(r)}
                      </span>
                    </button>
                    {isExp && (
                      <pre className="px-3 py-2 border-t border-ag-border/60 bg-[#0b0d12] text-[11px] font-mono text-ag-muted whitespace-pre-wrap break-all max-h-44 overflow-y-auto">
                        {text || '(无输出)'}
                      </pre>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>
    </ModalShell>
  )
}
