import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  KeyRound,
  Loader2,
  Lock,
  Power,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Terminal,
  Wrench,
} from 'lucide-react'
import type {
  HealthActionProgressEvent,
  HealthActionResult,
  HealthCheckItem,
  HealthUpdatePreview,
  ServerHealthReport,
  ServerView,
  SSHKeyMeta,
} from '../../types'
import { api } from '../../wailsApi'
import { copyToClipboard, errMsg } from '../../shared/utils/errors'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { KeyDeployModal } from '../keys/KeyDeployModal'

interface Props {
  sessionId: string
  serverId?: string
  servers?: ServerView[]
  sshKeys?: SSHKeyMeta[]
  onKeyDeployed?: () => void
  onToast: (msg: string, type?: 'info' | 'warning' | 'error') => void
  onOpenContainers?: () => void
}

function severityDot(sev: HealthCheckItem['severity']): string {
  switch (sev) {
    case 'critical':
      return 'bg-rose-400'
    case 'warn':
      return 'bg-amber-400'
    case 'info':
      return 'bg-sky-400'
    default:
      return 'bg-emerald-400'
  }
}

export const OpsHealthPanel: React.FC<Props> = ({
  sessionId,
  serverId = '',
  servers = [],
  sshKeys = [],
  onKeyDeployed,
  onToast,
  onOpenContainers,
}) => {
  const { confirm, dialogNode } = useActionDialogs()
  const [report, setReport] = useState<ServerHealthReport | null>(null)
  const [loadError, setLoadError] = useState('')
  const [loading, setLoading] = useState(false)
  const [refreshingIndex, setRefreshingIndex] = useState(false)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set())
  const [showCommands, setShowCommands] = useState(false)
  const [showOkItems, setShowOkItems] = useState(false)
  const [running, setRunning] = useState(false)
  const [progressList, setProgressList] = useState<HealthActionProgressEvent[]>([])
  const [lastResults, setLastResults] = useState<HealthActionResult[]>([])
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null)

  const [previewing, setPreviewing] = useState(false)
  const [previewOpen, setPreviewOpen] = useState(false)
  const [previewFilter, setPreviewFilter] = useState<'all' | 'security' | 'kernel'>('all')
  const [updatePreview, setUpdatePreview] = useState<HealthUpdatePreview | null>(null)
  const [copyingLogId, setCopyingLogId] = useState<string | null>(null)
  const [copiedLogId, setCopiedLogId] = useState<string | null>(null)
  const [deployModalKey, setDeployModalKey] = useState<SSHKeyMeta | null>(null)
  const [generatingKey, setGeneratingKey] = useState(false)
  const [needRedeployKey, setNeedRedeployKey] = useState(false)
  const mountedRef = useRef(true)

  const currentServer = useMemo(
    () => servers.find((s) => s.id === (serverId || report?.serverId || '')) || null,
    [servers, serverId, report?.serverId]
  )
  const deployInitialServerIds = useMemo(
    () => (currentServer ? [currentServer.id] : serverId ? [serverId] : []),
    [currentServer, serverId]
  )

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const applyDefaultSelections = useCallback((rep: ServerHealthReport) => {
    const next = new Set<string>()
    for (const it of rep.items || []) {
      if (it.actionable && it.riskTier === 'L1' && it.defaultChecked && it.actionId) {
        next.add(it.actionId)
      }
    }
    setSelectedIds(next)
  }, [])

  const runCheck = useCallback(
    async (refreshIndex = false) => {
      if (!sessionId) return
      if (refreshIndex) setRefreshingIndex(true)
      else setLoading(true)
      setLoadError('')
      try {
        const rep = await api.opsHealthCheck(sessionId, true, refreshIndex)
        if (!mountedRef.current) return
        setReport(rep)
        setUpdatePreview(null)
        setPreviewOpen(false)
        applyDefaultSelections(rep)
        if (refreshIndex) onToast('软件源索引已刷新')
      } catch (err) {
        if (mountedRef.current) {
          const msg = errMsg(err)
          setLoadError(msg)
          onToast(msg, 'error')
        }
      } finally {
        if (mountedRef.current) {
          setLoading(false)
          setRefreshingIndex(false)
        }
      }
    },
    [sessionId, applyDefaultSelections, onToast]
  )

  useEffect(() => {
    setReport(null)
    setLoadError('')
    setUpdatePreview(null)
    setPreviewOpen(false)
    setPreviewFilter('all')
    setProgressList([])
    setLastResults([])
    setExpandedLogId(null)
    setNeedRedeployKey(false)
    void runCheck(false)
  }, [sessionId, runCheck])

  useEffect(() => {
    if (!sessionId) return
    return api.onEvent<HealthActionProgressEvent>('ops:health-progress', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      setProgressList((prev) => {
        const idx = prev.findIndex((p) => p.actionId === ev.actionId)
        if (idx >= 0) {
          const copy = [...prev]
          copy[idx] = ev
          return copy
        }
        return [...prev, ev]
      })
      if (ev.status === 'error') {
        setExpandedLogId(ev.actionId)
      }
    })
  }, [sessionId])

  const { alertItems, updateItems, l1Items, okItems } = useMemo(() => {
    const items = report?.items || []
    const alerts: HealthCheckItem[] = []
    const updates: HealthCheckItem[] = []
    const l1: HealthCheckItem[] = []
    const ok: HealthCheckItem[] = []

    for (const it of items) {
      if (it.id === 'pkg_updates') {
        if (it.severity === 'ok') ok.push(it)
        else updates.push(it)
        continue
      }
      if (it.actionable && it.riskTier === 'L1') {
        l1.push(it)
        continue
      }
      if (it.severity === 'critical' || it.severity === 'warn') {
        alerts.push(it)
        continue
      }
      ok.push(it)
    }
    return { alertItems: alerts, updateItems: updates, l1Items: l1, okItems: ok }
  }, [report])

  const selectedL1Items = useMemo(
    () => l1Items.filter((it) => it.actionId && selectedIds.has(it.actionId)),
    [l1Items, selectedIds]
  )

  const toggleSelect = (actionId: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(actionId)) next.delete(actionId)
      else next.add(actionId)
      return next
    })
  }

  const executeActions = useCallback(
    async (actionIds: string[]) => {
      if (!sessionId || actionIds.length === 0 || running) return
      setRunning(true)
      setProgressList([])
      setLastResults([])
      setExpandedLogId(null)
      try {
        const res = await api.opsHealthOptimize(sessionId, actionIds)
        if (!mountedRef.current) return
        setLastResults(res.results || [])
        if (res.report?.supported) {
          setReport(res.report)
          setUpdatePreview(null)
          setPreviewOpen(false)
          applyDefaultSelections(res.report)
        }
        const failed = (res.results || []).find((r) => !r.ok)
        if (failed) {
          setExpandedLogId(failed.actionId)
          if (failed.actionId === 'disable_ssh_password' && (failed.error || '').includes('部署密钥')) {
            setNeedRedeployKey(true)
          }
          onToast(failed.error || `${failed.title}失败`, 'error')
        } else if (actionIds.length === 1 && actionIds[0] === 'reboot_server') {
          onToast('已发送重启指令，稍后可重新连接')
        } else if (actionIds.length === 1 && actionIds[0] === 'disable_ssh_password') {
          setNeedRedeployKey(false)
          onKeyDeployed?.()
          onToast('后台密钥试连通过，已关闭 SSH 密码登录')
        } else {
          onToast(`已完成 ${res.results?.length || 0} 项优化`)
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setRunning(false)
      }
    },
    [sessionId, running, applyDefaultSelections, onToast]
  )

  const handleTogglePreviewUpdates = async () => {
    if (!sessionId || previewing) return
    if (previewOpen) {
      setPreviewOpen(false)
      return
    }
    if (updatePreview) {
      setPreviewOpen(true)
      return
    }
    setPreviewing(true)
    try {
      const prev = await api.opsHealthPreviewUpdates(sessionId, false)
      if (mountedRef.current) {
        setUpdatePreview(prev)
        setPreviewFilter('all')
        setPreviewOpen(true)
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setPreviewing(false)
    }
  }

  const handleCopyIssueLogs = async (it: HealthCheckItem) => {
    if (!sessionId || copyingLogId) return
    setCopyingLogId(it.id)
    try {
      const rawLogs = await api.opsHealthInspectIssueLogs(sessionId, it.id, it.detail || '')
      if (!mountedRef.current) return
      const payload = `[异常项] ${it.title}：${it.statusText}${it.detail ? ` (${it.detail})` : ''}\n\n${rawLogs || '(未采集到日志输出)'}`
      await copyToClipboard(payload)
      setCopiedLogId(it.id)
      onToast('已复制异常日志')
      setTimeout(() => {
        if (mountedRef.current) {
          setCopiedLogId((cur) => (cur === it.id ? null : cur))
        }
      }, 2000)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setCopyingLogId(null)
    }
  }

  const handleConfirmReboot = async () => {
    const ok = await confirm({
      title: '重启服务器',
      message: '确定立即重启服务器吗？当前连接会中断，稍后可重新连接。',
      confirmLabel: '立即重启',
      danger: true,
    })
    if (ok) {
      await executeActions(['reboot_server'])
    }
  }

  const localUsesKey = currentServer?.authType === 'key' || currentServer?.authType === 'both'

  const handleConfirmDisablePassword = async () => {
    const ok = await confirm({
      title: '关闭密码登录',
      message: '确定关闭该服务器的 SSH 密码登录吗？将写入独立配置并执行 sshd -t 校验。',
      confirmLabel: '确认关闭',
      danger: true,
    })
    if (ok) {
      await executeActions(['disable_ssh_password'])
    }
  }

  const handleDeploySSHKey = async () => {
    if (generatingKey || running) return
    if (sshKeys.length > 0) {
      setDeployModalKey(sshKeys[0])
      return
    }
    const ok = await confirm({
      title: '生成并部署密钥',
      message: '密钥库暂无密钥，将自动生成一对 Ed25519 密钥并打开一键部署窗口。',
      confirmLabel: '生成并部署',
    })
    if (!ok) return
    setGeneratingKey(true)
    try {
      const created = await api.generateSSHKey('', 'ed25519', '', '')
      if (!mountedRef.current) return
      onKeyDeployed?.()
      setDeployModalKey(created)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setGeneratingKey(false)
    }
  }

  const handleConfirmUpgrade = async (mode: 'security' | 'kernel' | 'all') => {
    const label =
      mode === 'security' ? '安全更新（不含内核）' : mode === 'kernel' ? '内核更新' : '更新全部软件包'
    const actionId =
      mode === 'security' ? 'upgrade_security' : mode === 'kernel' ? 'upgrade_kernel' : 'upgrade_all'
    const hi = updatePreview?.highImpactNames || []
    let extra = ''
    if (mode === 'kernel') {
      const kPkg = report?.kernelUpdatePkg || updatePreview?.kernelPackages?.[0] || ''
      extra = `${kPkg ? `\n目标内核：${kPkg}` : ''}\n更新完成后需择机重启服务器生效`
    } else if (mode === 'security') {
      extra = '\n仅安装非内核安全补丁，不会改动系统内核'
    } else {
      const kernHint =
        report?.hasKernelUpdate && report?.kernelUpdatePkg
          ? `\n包含内核更新：${report.kernelUpdatePkg}（更新后需择机重启生效）`
          : ''
      const hiTip = hi.length > 0 ? `\n涉及关键组件：${hi.slice(0, 6).join(', ')}` : ''
      extra = kernHint + hiTip
    }
    const ok = await confirm({
      title: label,
      message: `确定在当前服务器执行「${label}」吗？${extra}`,
      confirmLabel: '开始更新',
      danger: mode === 'kernel' || (mode === 'all' && Boolean(report?.hasKernelUpdate || hi.length > 0)),
    })
    if (ok) {
      await executeActions([actionId])
    }
  }

  const canPrivileged = Boolean(report?.isRoot || report?.hasSudoNoPass)

  if (loading && !report) {
    return (
      <div className="py-14 flex flex-col items-center justify-center gap-2 text-xs text-ag-muted">
        <Loader2 className="w-5 h-5 animate-spin text-indigo-400" />
        <span>正在自检...</span>
      </div>
    )
  }

  if (!report) {
    return (
      <div className="py-12 flex flex-col items-center justify-center gap-3 text-xs">
        <AlertTriangle className="w-5 h-5 text-amber-400" />
        <span className="text-ag-muted text-center max-w-md">
          {loadError || '自检未能获取主机状态，请检查连接后重试'}
        </span>
        <button
          type="button"
          onClick={() => void runCheck(false)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs transition"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          重新自检
        </button>
      </div>
    )
  }

  if (!report.supported) {
    return <div className="py-12 text-center text-xs text-ag-subtle">当前主机不支持自动自检</div>
  }

  return (
    <div className="space-y-3.5 text-xs">
      {/* Top host metadata & actions */}
      <div className="rounded-xl bg-ag-input border border-ag-border px-3 py-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 min-w-0">
          <span className="font-medium text-ag-text truncate">{report?.osName || 'Linux'}</span>
          {report?.kernel && (
            <span className="font-mono text-[11px] text-ag-subtle truncate">{report.kernel}</span>
          )}
          {report?.isContainer && (
            <span className="px-1.5 py-0.5 rounded bg-sky-500/15 border border-sky-500/30 text-sky-300 text-[10px]">
              容器环境
            </span>
          )}
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] border ${
              canPrivileged
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                : 'bg-amber-500/15 border-amber-500/35 text-amber-300'
            }`}
          >
            {report?.isRoot ? 'root' : report?.hasSudoNoPass ? '免密 sudo' : '只读权限'}
          </span>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            disabled={loading || refreshingIndex || running || !canPrivileged}
            onClick={() => void runCheck(true)}
            title={canPrivileged ? '刷新软件源索引并复检' : '需要 root 或免密 sudo'}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition disabled:opacity-40"
          >
            {refreshingIndex ? <Loader2 className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3" />}
            刷新索引
          </button>
          <button
            type="button"
            disabled={loading || refreshingIndex || running}
            onClick={() => void runCheck(false)}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition disabled:opacity-40"
          >
            <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />
            重新自检
          </button>
        </div>
      </div>

      {/* Section 1: Alerts & real issues */}
      {alertItems.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-amber-300 px-0.5">
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>异常与提醒</span>
          </div>
          <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/60">
            {alertItems.map((it) => (
              <div key={it.id} className="px-3 py-2 flex items-start justify-between gap-3">
                <div className="flex items-start gap-2 min-w-0">
                  <span className={`w-2 h-2 rounded-full mt-1.5 shrink-0 ${severityDot(it.severity)}`} />
                  <div className="min-w-0">
                    <div className="text-ag-text font-medium">{it.title}</div>
                    {(it.id === 'ssh_auth' && it.actionId === 'disable_ssh_password' && !localUsesKey
                      ? '当前主机使用密码登录，请部署本机密钥并关闭密码'
                      : it.detail) && (
                      <div
                        className="text-[11px] text-ag-subtle font-mono truncate mt-0.5"
                        title={
                          it.id === 'ssh_auth' && it.actionId === 'disable_ssh_password' && !localUsesKey
                            ? '当前主机使用密码登录，请部署本机密钥并关闭密码'
                            : it.detail
                        }
                      >
                        {it.id === 'ssh_auth' && it.actionId === 'disable_ssh_password' && !localUsesKey
                          ? '当前主机使用密码登录，请部署本机密钥并关闭密码'
                          : it.detail}
                      </div>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span
                    className={`font-mono text-[11px] ${
                      it.severity === 'critical' ? 'text-rose-300' : 'text-amber-300'
                    }`}
                  >
                    {it.statusText}
                  </span>
                  {it.id === 'reboot_required' ? (
                    <button
                      type="button"
                      disabled={running || !canPrivileged}
                      onClick={() => void handleConfirmReboot()}
                      className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-200 text-[11px] font-medium transition disabled:opacity-40"
                    >
                      <Power className="w-3 h-3" />
                      重启服务器
                    </button>
                  ) : it.id === 'ssh_auth' ? (
                    it.actionId === 'disable_ssh_password' && localUsesKey && !needRedeployKey ? (
                      <button
                        type="button"
                        disabled={running || !canPrivileged}
                        onClick={() => void handleConfirmDisablePassword()}
                        className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-[11px] font-medium transition disabled:opacity-40"
                      >
                        <Lock className="w-3 h-3" />
                        关闭密码登录
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={running || generatingKey}
                        onClick={() => void handleDeploySSHKey()}
                        className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/45 text-indigo-200 text-[11px] font-medium transition disabled:opacity-40"
                      >
                        {generatingKey ? <Loader2 className="w-3 h-3 animate-spin" /> : <KeyRound className="w-3 h-3" />}
                        部署密钥
                      </button>
                    )
                  ) : (
                    <button
                      type="button"
                      disabled={Boolean(copyingLogId)}
                      onClick={() => void handleCopyIssueLogs(it)}
                      title="采集相关日志并复制到剪贴板"
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition disabled:opacity-45"
                    >
                      {copyingLogId === it.id ? (
                        <Loader2 className="w-3 h-3 animate-spin" />
                      ) : copiedLogId === it.id ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                      {copiedLogId === it.id ? '已复制' : '复制日志'}
                    </button>
                  )}
                  {it.id === 'docker_unhealthy' && onOpenContainers && (
                    <button
                      type="button"
                      onClick={onOpenContainers}
                      className="px-2 py-0.5 rounded bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition"
                    >
                      查看容器
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Section 2: System Updates (L2, standalone confirmation) */}
      {updateItems.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-sky-300 px-0.5">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>系统更新</span>
          </div>
          {updateItems.map((it) => {
            const hasSec = (report?.securityUpdates || 0) > 0
            const hasAny = (report?.totalUpdates || 0) > 0
            return (
              <div key={it.id} className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span className={`w-2 h-2 rounded-full shrink-0 ${severityDot(it.severity)}`} />
                    <span className="font-medium text-ag-text">{it.title}</span>
                    <span className="font-mono text-[11px] text-amber-300">{it.statusText}</span>
                  </div>
                  {hasAny && it.actionable && (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={previewing || running}
                        onClick={() => void handleTogglePreviewUpdates()}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition disabled:opacity-40"
                      >
                        {previewing ? (
                          <Loader2 className="w-3 h-3 animate-spin" />
                        ) : previewOpen ? (
                          <ChevronDown className="w-3 h-3" />
                        ) : (
                          <ChevronRight className="w-3 h-3" />
                        )}
                        {previewOpen ? '收起预览' : '预览更新包'}
                      </button>
                      {hasSec && (
                        <button
                          type="button"
                          disabled={running || !canPrivileged}
                          onClick={() => void handleConfirmUpgrade('security')}
                          className="px-2.5 py-1 rounded-md bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-[11px] font-medium transition disabled:opacity-40"
                        >
                          安全更新
                        </button>
                      )}
                      {report?.hasKernelUpdate && (
                        <button
                          type="button"
                          disabled={running || !canPrivileged}
                          onClick={() => void handleConfirmUpgrade('kernel')}
                          className="px-2.5 py-1 rounded-md bg-violet-500/20 hover:bg-violet-500/30 border border-violet-500/40 text-violet-200 text-[11px] font-medium transition disabled:opacity-40"
                        >
                          内核更新
                        </button>
                      )}
                      <button
                        type="button"
                        disabled={running || !canPrivileged}
                        onClick={() => void handleConfirmUpgrade('all')}
                        className="px-2.5 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] font-medium transition disabled:opacity-40"
                      >
                        全部更新
                      </button>
                    </div>
                  )}
                </div>

                {previewOpen && updatePreview && (() => {
                  const secPkgs = updatePreview.packages.filter((p) => p.security && !p.kernel)
                  const kernPkgs = updatePreview.packages.filter((p) => p.kernel)
                  const visiblePkgs =
                    previewFilter === 'security'
                      ? secPkgs
                      : previewFilter === 'kernel'
                        ? kernPkgs
                        : updatePreview.packages
                  return (
                    <div className="rounded-lg bg-ag-bg border border-ag-border p-2.5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <div className="flex items-center gap-2">
                          <span className="text-ag-muted">
                            共 {updatePreview.totalCount} 项
                            {secPkgs.length > 0 ? ` · 安全 ${secPkgs.length}` : ''}
                            {kernPkgs.length > 0 ? ` · 内核 ${kernPkgs.length}` : ''}
                          </span>
                          {(secPkgs.length > 0 || kernPkgs.length > 0) && (
                            <div className="inline-flex items-center bg-ag-input border border-ag-border rounded p-0.5 text-[10px]">
                              <button
                                type="button"
                                onClick={() => setPreviewFilter('all')}
                                className={`px-1.5 py-0.5 rounded transition ${
                                  previewFilter === 'all' ? 'bg-indigo-500/20 text-indigo-200' : 'text-ag-subtle hover:text-ag-text'
                                }`}
                              >
                                全部 ({updatePreview.packages.length})
                              </button>
                              {secPkgs.length > 0 && (
                                <button
                                  type="button"
                                  onClick={() => setPreviewFilter('security')}
                                  className={`px-1.5 py-0.5 rounded transition ${
                                    previewFilter === 'security' ? 'bg-amber-500/20 text-amber-200' : 'text-ag-subtle hover:text-ag-text'
                                  }`}
                                >
                                  安全 ({secPkgs.length})
                                </button>
                              )}
                              {kernPkgs.length > 0 && (
                                <button
                                  type="button"
                                  onClick={() => setPreviewFilter('kernel')}
                                  className={`px-1.5 py-0.5 rounded transition ${
                                    previewFilter === 'kernel' ? 'bg-violet-500/20 text-violet-200' : 'text-ag-subtle hover:text-ag-text'
                                  }`}
                                >
                                  内核 ({kernPkgs.length})
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                        {updatePreview.highImpactNames && updatePreview.highImpactNames.length > 0 && (
                          <span className="text-amber-300 font-medium">
                            关键组件：{updatePreview.highImpactNames.slice(0, 4).join(', ')}
                          </span>
                        )}
                      </div>
                      <div className="max-h-44 overflow-y-auto divide-y divide-ag-border/40 font-mono text-[11px]">
                        {visiblePkgs.slice(0, 80).map((pkg) => (
                          <div key={pkg.name} className="py-1 flex items-center justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="text-ag-text truncate">{pkg.name}</span>
                              {pkg.kernel && (
                                <span className="px-1 rounded bg-violet-500/20 text-violet-300 text-[10px] font-sans shrink-0">
                                  内核
                                </span>
                              )}
                              {pkg.security && (
                                <span className="px-1 rounded bg-amber-500/15 text-amber-300 text-[10px] font-sans shrink-0">
                                  安全
                                </span>
                              )}
                              {pkg.highImpact && !pkg.kernel && (
                                <span className="px-1 rounded bg-rose-500/15 text-rose-300 text-[10px] font-sans shrink-0">
                                  关键
                                </span>
                              )}
                            </div>
                            {pkg.detail && (
                              <span className="text-ag-subtle truncate max-w-[240px]" title={pkg.detail}>
                                {pkg.detail}
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )
                })()}
              </div>
            )
          })}
        </div>
      )}

      {/* Section 3: L1 Safe Cleanup & Basic Tuning */}
      {l1Items.length > 0 && (
        <div className="space-y-1.5">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold text-emerald-300 px-0.5">
            <Sparkles className="w-3.5 h-3.5" />
            <span>空间清理与调优</span>
          </div>
          <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/60">
            {l1Items.map((it) => {
              const aid = it.actionId || ''
              const checked = Boolean(aid && selectedIds.has(aid))
              return (
                <label
                  key={it.id}
                  className="px-3 py-2 flex items-center justify-between gap-3 cursor-pointer hover:bg-ag-elevated/50 transition"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={running}
                      onChange={() => aid && toggleSelect(aid)}
                      className="w-3.5 h-3.5 accent-indigo-500 shrink-0"
                    />
                    <span className="font-medium text-ag-text truncate">{it.title}</span>
                    <span className="px-1.5 py-0.5 rounded bg-ag-elevated border border-ag-border text-[10px] text-ag-subtle shrink-0">
                      {it.category === 'cleanup' ? '清理' : '调优'}
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-ag-muted shrink-0">{it.statusText}</span>
                </label>
              )
            })}
          </div>

          {showCommands && selectedL1Items.length > 0 && (
            <div className="rounded-xl bg-ag-bg border border-ag-border p-2.5 space-y-1.5 font-mono text-[11px] text-ag-muted">
              {selectedL1Items.map((it) => (
                <div key={it.id} className="break-all">
                  <span className="text-indigo-300"># {it.title}</span>
                  <div className="text-ag-text/90">{it.commandPreview}</div>
                </div>
              ))}
            </div>
          )}

          <div className="flex items-center justify-between gap-2 pt-0.5">
            <button
              type="button"
              disabled={selectedL1Items.length === 0}
              onClick={() => setShowCommands((v) => !v)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-ag-input hover:bg-ag-hover border border-ag-border text-ag-muted hover:text-ag-text text-[11px] transition disabled:opacity-40"
            >
              <Terminal className="w-3 h-3" />
              {showCommands ? '隐藏命令' : '查看命令'}
            </button>
            <button
              type="button"
              disabled={running || selectedL1Items.length === 0 || !canPrivileged}
              onClick={() => void executeActions(selectedL1Items.map((it) => it.actionId!).filter(Boolean))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/45 text-indigo-200 text-xs font-medium transition disabled:opacity-40"
            >
              {running ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Wrench className="w-3.5 h-3.5" />}
              一键优化 ({selectedL1Items.length})
            </button>
          </div>
        </div>
      )}

      {/* Live execution steps / results */}
      {(progressList.length > 0 || lastResults.length > 0) && (
        <div className="rounded-xl bg-ag-bg border border-ag-border divide-y divide-ag-border/60">
          {(progressList.length > 0 ? progressList : lastResults.map((r) => ({
            sessionId,
            actionId: r.actionId,
            title: r.title,
            status: r.ok ? 'done' : 'error',
            message: r.ok ? `${r.durationMs}ms` : undefined,
            output: r.output,
            error: r.error,
            done: true,
          }))).map((step) => {
            const expanded = expandedLogId === step.actionId
            const hasLog = Boolean(step.output || step.error)
            return (
              <div key={step.actionId} className="p-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    {step.status === 'running' ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin text-indigo-400 shrink-0" />
                    ) : step.status === 'error' ? (
                      <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    )}
                    <span className="font-medium text-ag-text truncate">{step.title}</span>
                    {step.error && (
                      <span className="text-rose-300 truncate">{step.error}</span>
                    )}
                  </div>
                  {hasLog && (
                    <button
                      type="button"
                      onClick={() => setExpandedLogId(expanded ? null : step.actionId)}
                      className="text-[11px] text-ag-muted hover:text-ag-text shrink-0"
                    >
                      {expanded ? '收起日志' : '展开日志'}
                    </button>
                  )}
                </div>
                {expanded && hasLog && (
                  <pre className="p-2 rounded-lg bg-ag-input border border-ag-border text-[11px] font-mono text-ag-muted whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
                    {step.output || step.error}
                  </pre>
                )}
              </div>
            )
          })}
        </div>
      )}

      {/* All clear empty state */}
      {report && alertItems.length === 0 && updateItems.length === 0 && l1Items.length === 0 && (
        <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 px-3.5 py-3 flex items-center gap-2 text-emerald-200">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>当前服务器状态正常，无需优化</span>
        </div>
      )}

      {/* Section 4: OK items (collapsed by default) */}
      {okItems.length > 0 && (
        <div className="rounded-xl bg-ag-input/60 border border-ag-border overflow-hidden">
          <button
            type="button"
            onClick={() => setShowOkItems((v) => !v)}
            className="w-full px-3 py-2 flex items-center justify-between text-[11px] text-ag-muted hover:text-ag-text transition"
          >
            <span className="inline-flex items-center gap-1.5">
              {showOkItems ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
              正常项 ({okItems.length})
            </span>
          </button>
          {showOkItems && (
            <div className="border-t border-ag-border/60 divide-y divide-ag-border/40">
              {okItems.map((it) => (
                <div key={it.id} className="px-3 py-1.5 flex items-center justify-between gap-2 text-[11px]">
                  <span className="inline-flex items-center gap-2 text-ag-muted">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                    {it.title}
                  </span>
                  <span className="font-mono text-ag-subtle">{it.statusText}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <KeyDeployModal
        open={Boolean(deployModalKey)}
        sshKey={deployModalKey}
        servers={servers}
        initialServerIds={deployInitialServerIds}
        zIndexClass="z-[60]"
        onClose={() => setDeployModalKey(null)}
        onDeployed={() => {
          setNeedRedeployKey(false)
          onKeyDeployed?.()
          void runCheck(false)
        }}
        onToast={(msg, type) => onToast(msg, type)}
      />

      {dialogNode}
    </div>
  )
}
