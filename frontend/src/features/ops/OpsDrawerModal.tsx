import React, { useEffect, useMemo, useState } from 'react'
import { Activity, AlertTriangle, Copy, Download, FileText, Loader2, Play, RefreshCw, RotateCw, Search, Square, X } from 'lucide-react'
import type { ComposeUpdateProgressEvent, ListeningPortItem, ProcessItem, ServerView, SessionInfo, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { ModalShell } from '../../shared/ModalShell'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { SetipPanel } from './SetipPanel'
import { ProxyAccelPanel } from './ProxyAccelPanel'
import { OpsHealthPanel } from './OpsHealthPanel'
import { formatDockerImageName, formatDockerVersionDiff } from './dockerFormat'
import { formatPortProcess, isContainerRunning, useOpsSlice, type OpsTab } from './useOpsSlice'

interface Props {
  open: boolean
  session: SessionInfo | null
  initialTab?: OpsTab
  servers?: ServerView[]
  sshKeys?: SSHKeyMeta[]
  onKeyDeployed?: () => void
  onClose: () => void
  onToast: (msg: string, type?: 'info' | 'warning' | 'error') => void
}

export const OpsDrawerModal: React.FC<Props> = ({ open, session, initialTab = 'health', servers = [], sshKeys = [], onKeyDeployed, onClose, onToast }) => {
  const {
    tab,
    setTab,
    snapshot,
    loading,
    busyKey,
    logModal,
    logsLoading,
    dockerUpdates,
    checkingUpdates,
    postUpdateWarning,
    dismissPostUpdateWarning,
    closeLogs,
    refresh,
    checkDockerUpdates,
    killProcess,
    runDockerAction,
    runDockerDirectPull,
    runDockerProxyPull,
    runUpdateAllDockerImages,
    openLogs,
    refreshLogs,
    copyLogs,
  } = useOpsSlice(open, session?.sessionId || null, onToast, initialTab)
  const { confirm, dialogNode } = useActionDialogs()
  const [search, setSearch] = useState('')
  const [pullImageInput, setPullImageInput] = useState('')
  const [pullProgress, setPullProgress] = useState<ComposeUpdateProgressEvent | null>(null)

  useEffect(() => {
    if (!open) {
      setSearch('')
      setPullProgress(null)
    }
  }, [open])

  useEffect(() => {
    if (!open || !session?.sessionId) return
    return api.onEvent<ComposeUpdateProgressEvent>('compose:update-progress', (ev) => {
      if (!ev || ev.sessionId !== session.sessionId) return
      if (ev.done) {
        setPullProgress(null)
      } else {
        setPullProgress(ev)
      }
    })
  }, [open, session?.sessionId])

  const handleKill = async (p: Pick<ProcessItem, 'pid' | 'command'>, force = false) => {
    const ok = await confirm({
      title: force ? '强制结束' : '结束进程',
      message: `确定${force ? '强制' : ''}结束进程 PID ${p.pid}${p.command ? ` (${p.command})` : ''} 吗？`,
      confirmLabel: force ? '强制结束' : '结束',
      danger: true,
    })
    if (ok) await killProcess(p.pid, force)
  }

  const handleKillPort = async (p: ListeningPortItem) => {
    await handleKill({ pid: p.pid, command: p.process || `:${p.port}` }, false)
  }

  const q = search.trim().toLowerCase()
  const filteredPorts = useMemo(() => {
    if (!q) return snapshot.ports
    return snapshot.ports.filter(
      (p) =>
        String(p.port).includes(q) ||
        String(p.pid).includes(q) ||
        (p.proto || '').toLowerCase().includes(q) ||
        (p.localAddr || '').toLowerCase().includes(q) ||
        (p.process || '').toLowerCase().includes(q)
    )
  }, [snapshot.ports, q])

  const filteredProcesses = useMemo(() => {
    if (!q) return snapshot.processes
    return snapshot.processes.filter(
      (p) =>
        String(p.pid).includes(q) ||
        (p.user || '').toLowerCase().includes(q) ||
        (p.command || '').toLowerCase().includes(q)
    )
  }, [snapshot.processes, q])

  const filteredContainers = useMemo(() => {
    if (!q) return snapshot.containers
    return snapshot.containers.filter(
      (c) =>
        (c.name || '').toLowerCase().includes(q) ||
        (c.image || '').toLowerCase().includes(q) ||
        (c.status || '').toLowerCase().includes(q) ||
        (c.ports || '').toLowerCase().includes(q)
    )
  }, [snapshot.containers, q])

  const updateByContainerId = useMemo(() => {
    const map = new Map<string, (NonNullable<typeof dockerUpdates>['items'])[number]>()
    for (const item of dockerUpdates?.items || []) {
      if (item.containerId) map.set(item.containerId, item)
    }
    return map
  }, [dockerUpdates])

  const outdatedContainerCount = useMemo(() => {
    return (dockerUpdates?.items || []).filter((it) => it.hasUpdate || it.localTagNewer).length
  }, [dockerUpdates])

  const tabs: { id: OpsTab; label: string; count?: number }[] = [
    { id: 'health', label: '自检' },
    { id: 'ports', label: '端口', count: snapshot.ports.length },
    { id: 'processes', label: '进程', count: snapshot.processes.length },
    { id: 'containers', label: '容器', count: snapshot.containers.length },
    { id: 'setip', label: '区域限制' },
    { id: 'proxy', label: '代理加速' },
  ]

  return (
    <>
      <ModalShell open={open} onClose={onClose}>
        <div className="w-full max-w-4xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[86vh]">
          <div className="px-5 py-3.5 border-b border-ag-border flex items-center justify-between gap-3 bg-ag-sidebar">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-300 shrink-0">
                <Activity className="w-4 h-4" />
              </div>
              <h2 className="text-sm font-semibold text-ag-text">运维</h2>
              {session && (
                <span className="text-xs text-ag-muted font-mono truncate">{session.serverName}</span>
              )}
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              {tab !== 'health' && tab !== 'setip' && tab !== 'proxy' && (
                <div className="relative w-32">
                  <Search className="w-3.5 h-3.5 text-ag-subtle absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="搜索"
                    className="w-full rounded-lg bg-ag-input border border-ag-border pl-7 pr-2 py-1 text-xs text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-indigo-500/60"
                  />
                </div>
              )}
              <div className="flex items-center bg-ag-input border border-ag-border rounded-lg p-0.5">
                {tabs.map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => setTab(t.id)}
                    className={`px-2.5 py-1 rounded-md text-xs font-medium transition ${
                      tab === t.id
                        ? 'bg-indigo-500/20 text-indigo-200'
                        : 'text-ag-muted hover:text-ag-text'
                    }`}
                  >
                    {t.count !== undefined ? `${t.label} (${t.count})` : t.label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                disabled={loading}
                onClick={() => void refresh()}
                title="刷新"
                className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              </button>
              <button
                type="button"
                onClick={onClose}
                aria-label="关闭运维窗口"
                className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto overflow-x-hidden p-4">
            {tab === 'health' && session && (
              <OpsHealthPanel
                sessionId={session.sessionId}
                serverId={session.serverId}
                servers={servers}
                sshKeys={sshKeys}
                onKeyDeployed={onKeyDeployed}
                onToast={onToast}
                onOpenContainers={() => setTab('containers')}
              />
            )}
            {tab === 'ports' && (
              filteredPorts.length === 0 ? (
                <div className="py-12 text-center text-xs text-ag-subtle">暂无数据</div>
              ) : (
                <table className="w-full text-xs text-left border-collapse">
                  <thead>
                    <tr className="text-ag-subtle border-b border-ag-border">
                      <th className="py-2 px-2 font-medium">协议</th>
                      <th className="py-2 px-2 font-medium">地址</th>
                      <th className="py-2 px-2 font-medium">端口</th>
                      <th className="py-2 px-2 font-medium">进程</th>
                      <th className="py-2 px-2 font-medium text-right" />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ag-border/50 font-mono">
                    {filteredPorts.map((p, idx) => {
                      const isBusy = p.pid > 1 && busyKey === `pid:${p.pid}`
                      return (
                        <tr key={`${p.proto}-${p.localAddr}-${p.port}-${idx}`} className="hover:bg-ag-elevated/60">
                          <td className="py-2 px-2 uppercase text-indigo-300">{p.proto}</td>
                          <td className="py-2 px-2 text-ag-muted">{p.localAddr}</td>
                          <td className="py-2 px-2 text-ag-text font-semibold">{p.port}</td>
                          <td className="py-2 px-2 text-ag-muted truncate max-w-[240px]">{formatPortProcess(p)}</td>
                          <td className="py-2 px-2 text-right">
                            {p.pid > 1 && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleKillPort(p)}
                                className="px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 text-[11px] font-sans transition disabled:opacity-40"
                              >
                                结束
                              </button>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )
            )}

            {tab === 'processes' && (
              filteredProcesses.length === 0 ? (
                <div className="py-12 text-center text-xs text-ag-subtle">暂无数据</div>
              ) : (
                <table className="w-full text-xs text-left border-collapse">
                  <thead>
                    <tr className="text-ag-subtle border-b border-ag-border">
                      <th className="py-2 px-2 font-medium">PID</th>
                      <th className="py-2 px-2 font-medium">用户</th>
                      <th className="py-2 px-2 font-medium text-right">CPU%</th>
                      <th className="py-2 px-2 font-medium text-right">MEM%</th>
                      <th className="py-2 px-2 font-medium">进程</th>
                      <th className="py-2 px-2 font-medium text-right" />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ag-border/50 font-mono">
                    {filteredProcesses.map((p) => {
                      const isBusy = busyKey === `pid:${p.pid}`
                      return (
                        <tr key={p.pid} className="hover:bg-ag-elevated/60">
                          <td className="py-2 px-2 text-ag-text">{p.pid}</td>
                          <td className="py-2 px-2 text-ag-muted">{p.user}</td>
                          <td className="py-2 px-2 text-right text-sky-300">{p.cpuPercent.toFixed(1)}</td>
                          <td className="py-2 px-2 text-right text-violet-300">{p.memPercent.toFixed(1)}</td>
                          <td className="py-2 px-2 text-ag-text truncate max-w-[230px]" title={p.command}>
                            {p.command}
                          </td>
                          <td className="py-2 px-2 text-right">
                            {p.pid > 1 && (
                              <div className="inline-flex items-center gap-1 font-sans">
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleKill(p, false)}
                                  className="px-2 py-0.5 rounded bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/30 text-rose-300 text-[11px] transition disabled:opacity-40"
                                >
                                  结束
                                </button>
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void handleKill(p, true)}
                                  className="px-2 py-0.5 rounded bg-rose-600/20 hover:bg-rose-600/35 border border-rose-500/45 text-rose-200 text-[11px] transition disabled:opacity-40"
                                >
                                  强制结束
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )
            )}

            {tab === 'containers' && (
              !snapshot.dockerAvailable ? (
                <div className="py-12 text-center text-xs text-ag-subtle">未检测到容器服务</div>
              ) : (
                <div className="space-y-3">
                  {/* Docker Image Pull Bar */}
                  <div className="rounded-xl bg-ag-input border border-ag-border p-2.5 flex flex-wrap items-center gap-2">
                    <input
                      type="text"
                      value={pullImageInput}
                      onChange={(e) => setPullImageInput(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' && pullImageInput.trim() && !busyKey) {
                          e.preventDefault()
                          const img = pullImageInput.trim()
                          void runDockerProxyPull(img, 'manual').then(() => setPullImageInput(''))
                        }
                      }}
                      placeholder="镜像名称"
                      className="flex-1 min-w-[180px] rounded-lg bg-ag-bg border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-cyan-500/60"
                    />
                    {pullProgress && (
                      <span className="text-[11px] font-mono text-cyan-300 shrink-0">
                        {pullProgress.message}
                      </span>
                    )}
                    <button
                      type="button"
                      disabled={!pullImageInput.trim() || Boolean(busyKey)}
                      onClick={() => {
                        const img = pullImageInput.trim()
                        if (!img) return
                        void runDockerDirectPull(img, 'manual').then(() => setPullImageInput(''))
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium shrink-0 transition disabled:opacity-45"
                    >
                      {busyKey === 'direct:manual' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Download className="w-3.5 h-3.5" />
                      )}
                      直接拉取
                    </button>
                    <button
                      type="button"
                      disabled={!pullImageInput.trim() || Boolean(busyKey)}
                      onClick={() => {
                        const img = pullImageInput.trim()
                        if (!img) return
                        void runDockerProxyPull(img, 'manual').then(() => setPullImageInput(''))
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-xs font-medium shrink-0 transition disabled:opacity-45"
                    >
                      {busyKey === 'pull:manual' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Download className="w-3.5 h-3.5" />
                      )}
                      代理拉取
                    </button>
                  </div>

                  {/* Docker Image Update Summary Bar */}
                  <div className="rounded-xl bg-ag-input/80 border border-ag-border px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="flex items-center gap-2 min-w-0">
                      {checkingUpdates ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin text-cyan-300 shrink-0" />
                          <span className="text-ag-muted truncate">正在检查镜像版本...</span>
                        </>
                      ) : dockerUpdates && dockerUpdates.totalChecked > 0 ? (
                        outdatedContainerCount > 0 ? (
                          <>
                            <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
                            <span className="text-ag-text font-medium truncate">
                              发现 {outdatedContainerCount} 个容器可更新
                            </span>
                          </>
                        ) : (
                          <>
                            <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" />
                            <span className="text-ag-text font-medium truncate">
                              全部镜像已是最新（{dockerUpdates.totalChecked} 个容器）
                            </span>
                          </>
                        )
                      ) : (
                        <span className="text-ag-subtle truncate">镜像版本检查</span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                      {outdatedContainerCount > 0 && (
                        <>
                          <button
                            type="button"
                            disabled={Boolean(busyKey) || checkingUpdates}
                            onClick={() => void runUpdateAllDockerImages('direct')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                          >
                            {busyKey === 'direct:all' ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <Download className="w-3 h-3" />
                            )}
                            直接更新全部
                          </button>
                          <button
                            type="button"
                            disabled={Boolean(busyKey) || checkingUpdates}
                            onClick={() => void runUpdateAllDockerImages('proxy')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-xs font-medium transition disabled:opacity-45"
                          >
                            {busyKey === 'pull:all' ? (
                              <Loader2 className="w-3 h-3 animate-spin" />
                            ) : (
                              <Download className="w-3 h-3" />
                            )}
                            代理更新全部
                          </button>
                        </>
                      )}
                      <button
                        type="button"
                        disabled={checkingUpdates || Boolean(busyKey)}
                        onClick={() => void checkDockerUpdates(true)}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs transition disabled:opacity-45"
                      >
                        <RefreshCw className={`w-3 h-3 ${checkingUpdates ? 'animate-spin' : ''}`} />
                        {dockerUpdates ? '重新检查' : '检查更新'}
                      </button>
                    </div>
                  </div>

                  {postUpdateWarning && (
                    <div
                      role="alert"
                      className="rounded-xl bg-amber-500/15 border border-amber-500/40 px-3 py-2 flex items-start justify-between gap-2 text-xs text-amber-200"
                    >
                      <div className="flex items-start gap-2 min-w-0">
                        <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                        <span className="leading-relaxed break-words">{postUpdateWarning}</span>
                      </div>
                      <button
                        type="button"
                        onClick={dismissPostUpdateWarning}
                        aria-label="关闭巡检告警"
                        className="p-0.5 rounded hover:bg-amber-500/20 text-amber-300/80 hover:text-amber-100 shrink-0 transition"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  )}

                  {filteredContainers.length === 0 ? (
                    <div className="py-10 text-center text-xs text-ag-subtle">暂无容器</div>
                  ) : (
                    <div className="space-y-2">
                      {filteredContainers.map((c) => {
                        const running = isContainerRunning(c)
                        const upd = updateByContainerId.get(c.id)
                        const isOutdated = Boolean(upd?.hasUpdate || upd?.localTagNewer)
                        const composeDir = (c.composeDir || upd?.composeDir || '').trim()
                        const rowBusyKey = composeDir ? `compose:${composeDir}` : c.id
                        const isDirectPulling =
                          busyKey === `direct:${rowBusyKey}` || (busyKey === 'direct:all' && isOutdated)
                        const isProxyPulling =
                          busyKey === `pull:${rowBusyKey}` || (busyKey === 'pull:all' && isOutdated)
                        const isBusy =
                          busyKey === `docker:${c.id}` ||
                          isDirectPulling ||
                          isProxyPulling ||
                          busyKey === 'direct:all' ||
                          busyKey === 'pull:all'
                        const rawOrResolvedImage =
                          upd?.image && !upd.image.startsWith('sha256:') ? upd.image : c.image
                        const canUpdate = Boolean(
                          composeDir || (rawOrResolvedImage && !rawOrResolvedImage.startsWith('sha256:'))
                        )
                        const displayImage = formatDockerImageName(rawOrResolvedImage)
                        const diff = formatDockerVersionDiff({
                          imageStale: c.imageStale,
                          localCreated: upd?.localCreated || c.imageCreated,
                          remoteCreated: upd?.remoteCreated,
                          hasUpdate: upd?.hasUpdate,
                          localTagNewer: upd?.localTagNewer,
                          checkError: upd?.checkError,
                          checked: Boolean(upd),
                        })
                        const badgeCls =
                          diff.tone === 'amber'
                            ? 'bg-amber-500/15 border-amber-500/35 text-amber-300'
                            : diff.tone === 'cyan'
                              ? 'bg-cyan-500/15 border-cyan-500/35 text-cyan-300'
                              : diff.tone === 'emerald'
                                ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-300'
                                : 'bg-ag-elevated border-ag-border text-ag-subtle'
                        return (
                          <div
                            key={c.id}
                            className="rounded-xl bg-ag-input border border-ag-border px-3.5 py-2.5 space-y-2"
                          >
                            <div className="flex items-center gap-2 min-w-0">
                              <span
                                className={`w-2 h-2 rounded-full shrink-0 ${
                                  running ? 'bg-emerald-400' : 'bg-ag-subtle'
                                }`}
                              />
                              <span
                                className="text-xs font-semibold text-ag-text shrink-0 max-w-[180px] truncate"
                                title={c.name}
                              >
                                {c.name}
                              </span>
                              <span
                                className="text-[11px] font-mono text-ag-muted min-w-0 flex-1 truncate"
                                title={rawOrResolvedImage}
                              >
                                {displayImage}
                              </span>
                              {diff.label && (
                                <span
                                  className={`px-1.5 py-0.5 rounded border text-[10px] font-medium shrink-0 ${badgeCls}`}
                                >
                                  {diff.label}
                                </span>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-ag-subtle font-mono min-w-0">
                              {diff.detail && <span className="shrink-0">{diff.detail}</span>}
                              <span className="shrink-0">状态: {c.status || c.state}</span>
                              {c.ports && (
                                <span className="truncate max-w-[460px]" title={c.ports}>
                                  端口: {c.ports}
                                </span>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <button
                                type="button"
                                disabled={isBusy || !canUpdate}
                                onClick={() => void runDockerDirectPull(rawOrResolvedImage, rowBusyKey, composeDir)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs transition disabled:opacity-45"
                              >
                                {isDirectPulling ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Download className="w-3 h-3" />
                                )}
                                直接更新
                              </button>
                              <button
                                type="button"
                                disabled={isBusy || !canUpdate}
                                onClick={() => void runDockerProxyPull(rawOrResolvedImage, rowBusyKey, composeDir)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-xs transition disabled:opacity-45"
                              >
                                {isProxyPulling ? (
                                  <Loader2 className="w-3 h-3 animate-spin" />
                                ) : (
                                  <Download className="w-3 h-3" />
                                )}
                                代理更新
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void openLogs(c)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs transition disabled:opacity-45"
                              >
                                <FileText className="w-3 h-3" />
                                日志
                              </button>
                              {running ? (
                                <>
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => void runDockerAction(c.id, 'restart')}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/30 text-indigo-300 text-xs transition disabled:opacity-45"
                                  >
                                    <RotateCw className="w-3 h-3" />
                                    重启
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isBusy}
                                    onClick={() => void runDockerAction(c.id, 'stop')}
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-200 text-xs transition disabled:opacity-45"
                                  >
                                    <Square className="w-3 h-3" />
                                    停止
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => void runDockerAction(c.id, 'start')}
                                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/30 text-emerald-200 text-xs transition disabled:opacity-45"
                                >
                                  <Play className="w-3 h-3" />
                                  启动
                                </button>
                              )}
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  )}
                </div>
              )
            )}

            {tab === 'setip' && (
              <SetipPanel session={session} onToast={onToast} />
            )}

            {tab === 'proxy' && (
              <ProxyAccelPanel session={session} onClose={onClose} onToast={onToast} />
            )}
          </div>
        </div>
      </ModalShell>

      {logModal && (
        <ModalShell open onClose={closeLogs} zIndexClass="z-[60]">
          <div className="w-full max-w-2xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[80vh]">
            <div className="px-4 py-3 border-b border-ag-border flex items-center justify-between bg-ag-sidebar">
              <span className="text-xs font-semibold text-ag-text font-mono truncate">
                日志 · {logModal.name}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  disabled={logsLoading}
                  onClick={() => void refreshLogs()}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text text-xs disabled:opacity-40"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${logsLoading ? 'animate-spin' : ''}`} />
                  刷新
                </button>
                <button
                  type="button"
                  disabled={!logModal.logs}
                  onClick={() => void copyLogs()}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text text-xs disabled:opacity-40"
                >
                  <Copy className="w-3.5 h-3.5" />
                  复制
                </button>
                <button
                  type="button"
                  onClick={closeLogs}
                  aria-label="关闭日志窗口"
                  className="p-1 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="flex-1 overflow-auto p-4 bg-ag-input text-[11px] font-mono text-ag-text whitespace-pre-wrap break-all">
              {logsLoading ? '加载中...' : logModal.logs || '暂无日志'}
            </pre>
          </div>
        </ModalShell>
      )}
      {dialogNode}
    </>
  )
}
