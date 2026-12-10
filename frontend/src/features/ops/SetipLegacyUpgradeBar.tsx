import React, { useEffect, useState } from 'react'
import { AlertTriangle, ArrowUpCircle, Loader2, ShieldCheck } from 'lucide-react'
import type {
  SetipInspectResult,
  SetipLegacyUpgradePlan,
  SetipLegacyUpgradeProgressEvent,
  SetipRunMode,
} from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

interface Props {
  sessionId: string
  serverId: string
  inspectRes: SetipInspectResult
  onUpgraded: () => Promise<void> | void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

// Windows-only legacy v1/v2 -> v3 upgrade helper (removable once all servers are upgraded).
export const SetipLegacyUpgradeBar: React.FC<Props> = ({
  sessionId,
  serverId,
  inspectRes,
  onUpgraded,
  onToast,
}) => {
  const [expanded, setExpanded] = useState(false)
  const [loadingPlan, setLoadingPlan] = useState(false)
  const [plan, setPlan] = useState<SetipLegacyUpgradePlan | null>(null)
  const [mode, setMode] = useState<SetipRunMode>(inspectRes.mode === 'server' ? 'server' : 'local')
  const [running, setRunning] = useState(false)
  const [progress, setProgress] = useState<SetipLegacyUpgradeProgressEvent | null>(null)
  const [errorText, setErrorText] = useState('')

  useEffect(() => {
    const unsub = api.onEvent<SetipLegacyUpgradeProgressEvent>('setip:legacy-upgrade-progress', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      setProgress(ev)
      if (ev.error) {
        setErrorText(ev.error)
      }
    })
    return () => unsub()
  }, [sessionId])

  if (!inspectRes.legacyDetected) return null

  const handleOpenPreview = async () => {
    if (expanded) {
      setExpanded(false)
      return
    }
    setExpanded(true)
    setErrorText('')
    if (!sessionId || loadingPlan) return
    setLoadingPlan(true)
    try {
      const p = await api.setipPreviewLegacyUpgrade(sessionId, serverId)
      setPlan(p)
      if (p?.mode === 'server' || p?.mode === 'local') {
        setMode(p.mode)
      }
    } catch (err) {
      const msg = errMsg(err)
      setErrorText(msg)
      onToast(msg, 'error')
    } finally {
      setLoadingPlan(false)
    }
  }

  const handleStartUpgrade = async () => {
    if (!sessionId || running) return
    setRunning(true)
    setErrorText('')
    setProgress({
      sessionId,
      serverId,
      stage: 'snapshot',
      percent: 5,
      message: '准备升级...',
      done: false,
    })
    try {
      const res = await api.setipRunLegacyUpgrade(sessionId, serverId, mode)
      onToast(`已升级至 v${res.newVersion}`)
      setExpanded(false)
      await onUpgraded()
    } catch (err) {
      const msg = errMsg(err)
      setErrorText(msg)
      onToast(msg, 'error')
    } finally {
      setRunning(false)
    }
  }

  const oldVerLabel = inspectRes.version ? `v${inspectRes.version.replace(/^v/i, '')}` : '旧版'

  return (
    <div className="rounded-xl bg-amber-500/10 border border-amber-500/35 p-3 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0" />
          <span className="text-xs font-medium text-amber-100">
            检测到旧版 {oldVerLabel}
          </span>
        </div>

        <button
          type="button"
          disabled={!sessionId || running}
          onClick={() => void handleOpenPreview()}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-amber-500/25 hover:bg-amber-500/35 border border-amber-400/50 text-amber-100 text-xs font-medium transition disabled:opacity-45"
        >
          <ArrowUpCircle className="w-3.5 h-3.5" />
          {expanded ? '收起' : '升级至 v3'}
        </button>
      </div>

      {expanded && (
        <div className="pt-2 border-t border-amber-500/25 space-y-2.5">
          {loadingPlan ? (
            <div className="flex items-center gap-2 text-xs text-amber-200">
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
              读取旧版规则...
            </div>
          ) : plan ? (
            <>
              <div className="flex flex-wrap items-center gap-2 text-[11px] text-amber-100/90">
                <span>端口规则 {plan.rules?.length || 0} 条</span>
                <span>·</span>
                <span>转发 {plan.forwards?.length || 0} 条</span>
                <span>·</span>
                <span>NPM 组 {plan.npmGroups?.length || 0} 个</span>
                <span>·</span>
                <span>架构 {plan.arch}</span>
              </div>

              {plan.warnings && plan.warnings.length > 0 && (
                <div className="flex items-center gap-1.5 text-[11px] text-amber-200">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>{plan.warnings[0]}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex bg-ag-panel border border-ag-border rounded-lg p-0.5">
                  {(['local', 'server'] as SetipRunMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      disabled={running}
                      onClick={() => setMode(m)}
                      className={`px-2 py-0.5 rounded-md text-[11px] font-medium transition ${
                        mode === m
                          ? 'bg-indigo-500/25 text-indigo-200'
                          : 'text-ag-muted hover:text-ag-text'
                      }`}
                    >
                      {m === 'local' ? '本地拉取' : '服务器运行'}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  disabled={running}
                  onClick={() => void handleStartUpgrade()}
                  className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-white text-xs font-medium transition disabled:opacity-45"
                >
                  {running && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  开始升级
                </button>
              </div>

              {running && progress && (
                <div className="space-y-1">
                  <div className="flex justify-between text-[11px] text-amber-100">
                    <span>{progress.message}</span>
                    <span>{progress.percent}%</span>
                  </div>
                  <div className="h-1.5 w-full rounded-full bg-ag-panel overflow-hidden">
                    <div
                      className="h-full bg-amber-400 transition-all duration-300"
                      style={{ width: `${Math.min(100, Math.max(5, progress.percent))}%` }}
                    />
                  </div>
                </div>
              )}

              {errorText && (
                <div className="rounded-lg bg-rose-500/15 border border-rose-500/40 px-2.5 py-1.5 text-[11px] text-rose-200 break-all">
                  {errorText}
                </div>
              )}
            </>
          ) : null}
        </div>
      )}
    </div>
  )
}
