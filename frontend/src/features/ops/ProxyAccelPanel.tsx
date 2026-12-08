import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Download, Loader2, Play, Power, RefreshCw, Zap } from 'lucide-react'
import type {
  ProxyDownloadProgressEvent,
  RemoteProxyStatus,
  SessionInfo,
} from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

export function formatProxyEndpointLabel(status?: RemoteProxyStatus | null): string {
  if (status?.enabled && status.listenPort > 0) {
    return `已开启 127.0.0.1:${status.listenPort}`
  }
  return '未开启'
}

export function formatProxyRouteTag(viaAppProxy?: boolean): string {
  return viaAppProxy ? '全局代理' : '本机直连'
}

interface Props {
  session: SessionInfo | null
  onClose?: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const ProxyAccelPanel: React.FC<Props> = ({ session, onClose, onToast }) => {
  const sessionId = session?.sessionId || ''

  const [status, setStatus] = useState<RemoteProxyStatus | null>(null)
  const [urlInput, setUrlInput] = useState('')
  const [destInput, setDestInput] = useState('')
  const [argsInput, setArgsInput] = useState('')
  const [progress, setProgress] = useState<ProxyDownloadProgressEvent | null>(null)
  const [busyAction, setBusyAction] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const clearTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (clearTimerRef.current) {
        clearTimeout(clearTimerRef.current)
      }
    }
  }, [])

  const loadStatus = useCallback(async () => {
    if (!sessionId) return
    try {
      const st = await api.sessionProxyGetStatus(sessionId)
      if (mountedRef.current && st) {
        setStatus(st)
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast(errMsg(err), 'error')
      }
    }
  }, [sessionId, onToast])

  useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  useEffect(() => {
    if (!sessionId) return
    const unsubStatus = api.onEvent<RemoteProxyStatus>('proxy:session-status', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      setStatus(ev)
    })
    const unsubProgress = api.onEvent<ProxyDownloadProgressEvent>('proxy:download-progress', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      if (clearTimerRef.current) {
        clearTimeout(clearTimerRef.current)
        clearTimerRef.current = null
      }
      if (ev.done) {
        setProgress(ev)
        clearTimerRef.current = setTimeout(() => {
          clearTimerRef.current = null
          if (mountedRef.current) {
            setProgress((cur) => (cur?.done ? null : cur))
          }
        }, 1400)
      } else {
        setProgress(ev)
      }
    })
    return () => {
      unsubStatus()
      unsubProgress()
    }
  }, [sessionId])

  const handleToggleProxy = async () => {
    if (!sessionId || busyAction) return
    const next = !status?.enabled
    setBusyAction('toggle')
    try {
      const st = await api.sessionProxySetEnabled(sessionId, next, true)
      if (mountedRef.current && st) {
        setStatus(st)
        onToast(st.enabled ? `已开启 127.0.0.1:${st.listenPort}` : '已关闭')
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast(errMsg(err), 'error')
      }
    } finally {
      if (mountedRef.current) {
        setBusyAction(null)
      }
    }
  }

  const handleSystemUpdate = async (mode: 'upgrade' | 'refresh') => {
    if (!sessionId || busyAction) return
    setBusyAction(`sys:${mode}`)
    try {
      const st = await api.sessionProxySystemUpdate(sessionId, mode)
      if (mountedRef.current) {
        if (st) setStatus(st)
        onToast(mode === 'upgrade' ? '已开始系统更新' : '已开始刷新软件源')
        onClose?.()
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast(errMsg(err), 'error')
      }
    } finally {
      if (mountedRef.current) {
        setBusyAction(null)
      }
    }
  }

  const handleDownload = async (executeInTerminal: boolean) => {
    const cleanUrl = urlInput.trim()
    if (!cleanUrl) {
      onToast('请输入 URL', 'error')
      return
    }
    if (!sessionId || busyAction) return
    setBusyAction(executeInTerminal ? 'dl:exec' : 'dl:save')
    try {
      const res = await api.sessionProxyDownload({
        sessionId,
        url: cleanUrl,
        destPath: destInput.trim(),
        executeInTerminal,
        scriptArgs: executeInTerminal ? argsInput.trim() : '',
      })
      if (mountedRef.current) {
        if (executeInTerminal) {
          onToast('已拉取并开始执行')
          onClose?.()
        } else {
          onToast(`已保存 ${res.savedPath}`)
        }
      }
    } catch (err) {
      if (mountedRef.current) {
        onToast(errMsg(err), 'error')
      }
    } finally {
      if (mountedRef.current) {
        setBusyAction(null)
      }
    }
  }

  const enabled = Boolean(status?.enabled)
  const routeTag = formatProxyRouteTag(status?.viaAppProxy)
  const pct = progress ? Math.max(0, Math.min(100, progress.percent || 0)) : 0
  const hasProgressErr = Boolean(progress?.error)

  return (
    <div className="space-y-3.5 text-xs">
      {/* Section 1: 会话代理 */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="font-semibold text-ag-text">会话代理</span>
          <span
            className={`px-2 py-0.5 rounded-md border font-mono text-[11px] ${
              enabled
                ? 'bg-emerald-500/15 border-emerald-500/35 text-emerald-200'
                : 'bg-ag-elevated border-ag-border text-ag-muted'
            }`}
          >
            {formatProxyEndpointLabel(status)}
          </span>
          <span
            className={`px-2 py-0.5 rounded-md border text-[11px] font-medium ${
              status?.viaAppProxy
                ? 'bg-cyan-500/15 border-cyan-500/35 text-cyan-200'
                : 'bg-ag-elevated border-ag-border text-ag-muted'
            }`}
          >
            {routeTag}
          </span>
        </div>

        <button
          type="button"
          disabled={!sessionId || Boolean(busyAction)}
          onClick={() => void handleToggleProxy()}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium transition disabled:opacity-45 ${
            enabled
              ? 'bg-rose-500/15 hover:bg-rose-500/25 border-rose-500/35 text-rose-200'
              : 'bg-cyan-500/20 hover:bg-cyan-500/30 border-cyan-500/40 text-cyan-100'
          }`}
        >
          {busyAction === 'toggle' ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" />
          ) : (
            <Power className="w-3.5 h-3.5" />
          )}
          {enabled ? '关闭' : '开启'}
        </button>
      </div>

      {/* Section 2: 系统更新 */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3.5 flex flex-wrap items-center justify-between gap-3">
        <span className="font-semibold text-ag-text">系统更新</span>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={!sessionId || Boolean(busyAction)}
            onClick={() => void handleSystemUpdate('refresh')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busyAction === 'sys:refresh' ? 'animate-spin' : ''}`} />
            刷新软件源
          </button>
          <button
            type="button"
            disabled={!sessionId || Boolean(busyAction)}
            onClick={() => void handleSystemUpdate('upgrade')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/40 text-indigo-200 text-xs font-medium transition disabled:opacity-45"
          >
            {busyAction === 'sys:upgrade' ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Zap className="w-3.5 h-3.5" />
            )}
            更新系统
          </button>
        </div>
      </div>

      {/* Section 3: 拉取脚本 / 文件 */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3.5 space-y-2.5">
        <div className="font-semibold text-ag-text">拉取脚本 / 文件</div>

        <input
          type="url"
          value={urlInput}
          onChange={(e) => setUrlInput(e.target.value)}
          placeholder="https://raw.githubusercontent.com/..."
          className="w-full rounded-lg bg-ag-panel border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-cyan-500/60"
        />

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
          <input
            type="text"
            value={destInput}
            onChange={(e) => setDestInput(e.target.value)}
            placeholder="留空保存至当前目录 / 临时脚本"
            className="w-full rounded-lg bg-ag-panel border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-cyan-500/60"
          />
          <input
            type="text"
            value={argsInput}
            onChange={(e) => setArgsInput(e.target.value)}
            placeholder="执行参数（可选）"
            className="w-full rounded-lg bg-ag-panel border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-cyan-500/60"
          />
        </div>

        {progress && (
          <div className="rounded-lg bg-ag-panel border border-ag-border px-3 py-2 space-y-1.5">
            <div className="flex items-center justify-between gap-2 text-[11px]">
              <span className={`truncate ${hasProgressErr ? 'text-rose-300' : 'text-cyan-200'}`}>
                {progress.message}
              </span>
              {!hasProgressErr && (
                <span className="font-mono text-cyan-300 shrink-0">{pct}%</span>
              )}
            </div>
            {!hasProgressErr && (
              <div className="h-1 w-full rounded-full bg-ag-border/70 overflow-hidden">
                <div
                  className="h-full bg-cyan-400 transition-all duration-150"
                  style={{ width: `${Math.max(4, pct)}%` }}
                />
              </div>
            )}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 pt-0.5">
          <button
            type="button"
            disabled={!sessionId || !urlInput.trim() || Boolean(busyAction)}
            onClick={() => void handleDownload(false)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
          >
            {busyAction === 'dl:save' ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Download className="w-3.5 h-3.5" />
            )}
            拉取到服务器
          </button>
          <button
            type="button"
            disabled={!sessionId || !urlInput.trim() || Boolean(busyAction)}
            onClick={() => void handleDownload(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-100 text-xs font-medium transition disabled:opacity-45"
          >
            {busyAction === 'dl:exec' ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )}
            拉取并执行
          </button>
        </div>
      </div>
    </div>
  )
}
