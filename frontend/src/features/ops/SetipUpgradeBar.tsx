import React, { useEffect, useState } from 'react'
import { AlertTriangle, ArrowUpCircle, Loader2, X } from 'lucide-react'
import type {
  SetipInspectResult,
  SetipRunMode,
  SetipUpgradePlan,
  SetipUpgradeProgressEvent,
} from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { formatRegionSelectionLabel } from './setipRegionUtils'

interface Props {
  sessionId: string
  serverId: string
  inspectRes: SetipInspectResult | null
  defaultMode: SetipRunMode
  onUpgraded: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

// Temporary Windows-only setip server upgrade helper bar (removable once all servers are migrated to v3.2.4).
export const SetipUpgradeBar: React.FC<Props> = ({
  sessionId,
  serverId,
  inspectRes,
  defaultMode,
  onUpgraded,
  onToast,
}) => {
  const [previewLoading, setPreviewLoading] = useState(false)
  const [running, setRunning] = useState(false)
  const [plan, setPlan] = useState<SetipUpgradePlan | null>(null)
  const [mode, setMode] = useState<SetipRunMode>(defaultMode)
  const [progress, setProgress] = useState<SetipUpgradeProgressEvent | null>(null)

  const needsUpgrade = Boolean(
    inspectRes &&
      (inspectRes.legacyDetected ||
        inspectRes.hasResiduals ||
        inspectRes.needsScriptUpgrade ||
        !inspectRes.installed)
  )

  useEffect(() => {
    setPlan(null)
    setProgress(null)
  }, [sessionId, serverId])

  useEffect(() => {
    if (!sessionId) return
    return api.onEvent<SetipUpgradeProgressEvent>('setip:upgrade-progress', (ev) => {
      if (ev.sessionId === sessionId) {
        setProgress(ev)
      }
    })
  }, [sessionId])

  if (!sessionId || !needsUpgrade) {
    return null
  }

  const oldVerLabel = inspectRes?.version ? `v${inspectRes.version}` : '旧版'
  const targetVerLabel = inspectRes?.localScriptVersion ? `v${inspectRes.localScriptVersion}` : 'v3.2.5'

  const handlePreview = async () => {
    if (!sessionId || previewLoading || running) return
    setPreviewLoading(true)
    try {
      const p = await api.setipPreviewUpgrade(sessionId, serverId)
      setPlan(p)
      setMode(p.mode === 'server' ? 'server' : 'local')
    } catch (err) {
      onToast(errMsg(err), 'error')
    } finally {
      setPreviewLoading(false)
    }
  }

  const handleRunUpgrade = async () => {
    if (!sessionId || running) return
    setRunning(true)
    setProgress(null)
    try {
      const res = await api.setipRunUpgrade(sessionId, serverId, mode)
      setPlan(null)
      onToast(`已升级至 v${res.newVersion}`)
      onUpgraded()
    } catch (err) {
      onToast(errMsg(err), 'error')
    } finally {
      setRunning(false)
    }
  }

  return (
    <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-3 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-amber-100">
          <ArrowUpCircle className="w-4 h-4 text-amber-300 shrink-0" />
          <span className="font-medium">
            {inspectRes?.hasResiduals && !inspectRes?.needsScriptUpgrade
              ? '检测到旧版残留'
              : `setip ${oldVerLabel} → ${targetVerLabel}`}
          </span>
          {inspectRes?.hasResiduals && (
            <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[11px]">
              含旧文件残留
            </span>
          )}
        </div>

        {!plan && (
          <button
            type="button"
            disabled={previewLoading || running}
            onClick={() => void handlePreview()}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-amber-500/25 hover:bg-amber-500/35 border border-amber-400/50 text-amber-100 font-medium transition disabled:opacity-45"
          >
            {previewLoading && <Loader2 className="w-3 h-3 animate-spin" />}
            升级到新版
          </button>
        )}
      </div>

      {plan && (
        <div className="rounded-lg bg-ag-panel border border-ag-border p-2.5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 text-ag-text">
              <span>防火墙 {plan.rules.length}</span>
              {(plan.forwards?.length || 0) > 0 && <span>· 转发 {plan.forwards?.length}</span>}
              {(plan.npmGroups?.length || 0) > 0 && <span>· NPM {plan.npmGroups?.length}</span>}
            </div>

            <div className="inline-flex bg-ag-input border border-ag-border rounded-md p-0.5">
              {(['local', 'server'] as SetipRunMode[]).map((m) => (
                <button
                  key={m}
                  type="button"
                  disabled={running}
                  onClick={() => setMode(m)}
                  className={`px-2 py-0.5 rounded text-[11px] font-medium transition ${
                    mode === m ? 'bg-indigo-500/25 text-indigo-200' : 'text-ag-muted hover:text-ag-text'
                  }`}
                >
                  {m === 'local' ? '本地' : '服务端'}
                </button>
              ))}
            </div>
          </div>

          {plan.rules.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {plan.rules.slice(0, 6).map((r, idx) => (
                <span
                  key={`${r.ports}-${idx}`}
                  className="px-2 py-0.5 rounded border border-ag-border bg-ag-input font-mono text-[11px] text-ag-muted"
                >
                  {r.ports} → {formatRegionSelectionLabel(r.regions)}
                </span>
              ))}
              {plan.rules.length > 6 && (
                <span className="text-[11px] text-ag-subtle">+{plan.rules.length - 6}</span>
              )}
            </div>
          )}

          {plan.warnings && plan.warnings.length > 0 && (
            <div className="space-y-0.5 text-[11px] text-amber-200">
              {plan.warnings.map((w, i) => (
                <div key={i} className="flex items-center gap-1.5">
                  <AlertTriangle className="w-3 h-3 shrink-0" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}

          {running && progress && (
            <div className="space-y-1">
              <div className="flex items-center justify-between text-[11px] text-ag-muted">
                <span>{progress.message}</span>
                <span>{progress.percent}%</span>
              </div>
              <div className="h-1.5 rounded-full bg-ag-input overflow-hidden">
                <div
                  className="h-full bg-amber-400 transition-all duration-200"
                  style={{ width: `${Math.max(4, Math.min(100, progress.percent))}%` }}
                />
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-1.5 pt-0.5">
            <button
              type="button"
              disabled={running}
              onClick={() => setPlan(null)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-input hover:bg-ag-hover border border-ag-border text-ag-muted transition disabled:opacity-45"
            >
              <X className="w-3 h-3" />
              取消
            </button>
            <button
              type="button"
              disabled={running}
              onClick={() => void handleRunUpgrade()}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-amber-500/25 hover:bg-amber-500/35 border border-amber-400/50 text-amber-100 font-medium transition disabled:opacity-45"
            >
              {running && <Loader2 className="w-3 h-3 animate-spin" />}
              确认升级
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
