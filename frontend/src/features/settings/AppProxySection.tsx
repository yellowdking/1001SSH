import React, { useEffect, useState } from 'react'
import { Globe, Loader2 } from 'lucide-react'
import type { AppSettings, ProxyConfig, ProxyTestResult, ProxyType } from '../../types'
import { errMsg } from '../../shared/utils/errors'
import { NumericInput } from '../../shared/NumericInput'
import { api } from '../../wailsApi'

export function buildAppProxyTestPayload(draft: AppSettings): ProxyConfig {
  const rawType = (draft.appProxyType || 'http').toLowerCase()
  const type: ProxyType = rawType === 'socks5' ? 'socks5' : 'http'
  return {
    type,
    host: (draft.appProxyHost || '').trim(),
    port: Number.isInteger(draft.appProxyPort) && (draft.appProxyPort || 0) > 0 ? draft.appProxyPort! : 0,
    username: (draft.appProxyUsername || '').trim(),
    password: draft.appProxyPassword || '',
  }
}

export function formatProxyTestFeedback(res: ProxyTestResult): { ok: boolean; text: string } {
  if (res.ok) {
    return { ok: true, text: `已连通 ${Math.max(0, Math.round(res.latencyMs || 0))}ms` }
  }
  return { ok: false, text: res.message || '连接失败' }
}

interface Props {
  draft: AppSettings
  patch: (p: Partial<AppSettings>) => void
}

export const AppProxySection: React.FC<Props> = ({ draft, patch }) => {
  const [testing, setTesting] = useState(false)
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null)

  const enabled = Boolean(draft.appProxyEnabled)
  const proxyType: 'http' | 'socks5' = draft.appProxyType === 'socks5' ? 'socks5' : 'http'
  const host = draft.appProxyHost || ''
  const port = draft.appProxyPort && draft.appProxyPort > 0 ? draft.appProxyPort : 7890

  useEffect(() => {
    setFeedback(null)
  }, [draft.appProxyType, draft.appProxyHost, draft.appProxyPort, draft.appProxyUsername, draft.appProxyPassword])

  const handleTest = async () => {
    if (testing) return
    const payload = buildAppProxyTestPayload({
      ...draft,
      appProxyType: proxyType,
      appProxyPort: port,
    })
    if (!payload.host) {
      setFeedback({ ok: false, text: '请输入地址' })
      return
    }
    setTesting(true)
    setFeedback(null)
    try {
      const res = await api.testAppProxy(payload)
      setFeedback(formatProxyTestFeedback(res))
    } catch (err) {
      setFeedback({ ok: false, text: errMsg(err) })
    } finally {
      setTesting(false)
    }
  }

  return (
    <section className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 uppercase tracking-wider">
          <Globe className="w-3.5 h-3.5" />
          全局代理
        </div>
        {enabled && (
          <div className="flex items-center gap-2">
            {feedback && (
              <span className={`text-[11px] font-mono ${feedback.ok ? 'text-emerald-300' : 'text-rose-300'}`}>
                {feedback.text}
              </span>
            )}
            <button
              type="button"
              disabled={testing}
              onClick={() => void handleTest()}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-200 text-xs font-medium transition disabled:opacity-45"
            >
              {testing && <Loader2 className="w-3 h-3 animate-spin" />}
              测试连通
            </button>
          </div>
        )}
      </div>

      <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/70">
        <label className="flex items-center justify-between p-2.5 cursor-pointer">
          <span className="pr-3 text-xs text-ag-text">启用代理</span>
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => {
              const nextEnabled = e.target.checked
              patch({
                appProxyEnabled: nextEnabled,
                appProxyType: proxyType,
                ...(nextEnabled && (!draft.appProxyPort || draft.appProxyPort <= 0) ? { appProxyPort: 7890 } : {}),
                ...(nextEnabled && !draft.appProxyHost ? { appProxyHost: '127.0.0.1' } : {}),
              })
            }}
            className="w-4 h-4 accent-indigo-500 shrink-0"
          />
        </label>

        {enabled && (
          <div className="p-3 space-y-3">
            <div className="grid grid-cols-12 gap-2.5">
              <div className="col-span-4">
                <label className="block text-[11px] text-ag-muted mb-1">类型</label>
                <div className="grid grid-cols-2 gap-1 bg-ag-elevated border border-ag-border rounded-lg p-0.5">
                  {(['http', 'socks5'] as const).map((t) => (
                    <button
                      key={t}
                      type="button"
                      onClick={() => patch({ appProxyType: t })}
                      className={`py-1 rounded-md text-xs font-medium uppercase transition ${
                        proxyType === t
                          ? 'bg-cyan-500/20 text-cyan-200'
                          : 'text-ag-muted hover:text-ag-text'
                      }`}
                    >
                      {t.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
              <div className="col-span-5">
                <label className="block text-[11px] text-ag-muted mb-1">地址</label>
                <input
                  type="text"
                  value={host}
                  placeholder="127.0.0.1"
                  onChange={(e) => patch({ appProxyHost: e.target.value })}
                  className="ag-input font-mono py-1.5"
                />
              </div>
              <div className="col-span-3">
                <label className="block text-[11px] text-ag-muted mb-1">端口</label>
                <NumericInput
                  min={1}
                  max={65535}
                  fallback={7890}
                  placeholder="7890"
                  value={port}
                  onChange={(nextPort) => patch({ appProxyPort: nextPort })}
                  className="ag-input font-mono py-1.5"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div>
                <label className="block text-[11px] text-ag-muted mb-1">账号</label>
                <input
                  type="text"
                  value={draft.appProxyUsername || ''}
                  onChange={(e) => patch({ appProxyUsername: e.target.value })}
                  className="ag-input font-mono py-1.5"
                />
              </div>
              <div>
                <label className="block text-[11px] text-ag-muted mb-1">密码</label>
                <input
                  type="password"
                  value={draft.appProxyPassword || ''}
                  onChange={(e) => patch({ appProxyPassword: e.target.value })}
                  className="ag-input font-mono py-1.5"
                />
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}
