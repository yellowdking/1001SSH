import { forwardRef, useCallback, useEffect, useImperativeHandle, useRef, useState } from 'react'
import { Cloud, CloudDownload, CloudUpload, Loader2, ChevronDown, ChevronRight, Lock } from 'lucide-react'
import type { WebDAVSyncSaveRequest, WebDAVSyncView, WebDAVTestResult } from '../../types'
import { errMsg } from '../../shared/utils/errors'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { api } from '../../wailsApi'

const REMOTE_EXISTS_PREFIX = 'ERR_WEBDAV_REMOTE_EXISTS:'

export interface WebdavFormState {
  enabled: boolean
  url: string
  hasUrl: boolean
  username: string
  hasUsername: boolean
  password: string
  hasPassword: boolean
  syncPassword: string
  hasSyncPassword: boolean
  insecureSkipVerify: boolean
}

export function buildWebdavSaveRequest(form: WebdavFormState): WebDAVSyncSaveRequest {
  const url = (form.url || '').trim()
  const username = (form.username || '').trim()
  return {
    enabled: Boolean(form.enabled),
    url,
    keepExistingUrl: form.hasUrl && !url,
    username,
    keepExistingUsername: form.hasUsername && !username,
    password: form.password || '',
    keepExistingPassword: form.hasPassword && !form.password,
    syncPassword: form.syncPassword || '',
    keepExistingSyncPassword: form.hasSyncPassword && !form.syncPassword,
    insecureSkipVerify: Boolean(form.insecureSkipVerify),
  }
}

export function isRemoteExistsGuardError(msg: string): boolean {
  return msg.includes(REMOTE_EXISTS_PREFIX)
}

export function formatSyncTimestamp(iso?: string): string {
  if (!iso) return ''
  const dt = new Date(iso)
  if (Number.isNaN(dt.getTime())) return ''
  const hh = String(dt.getHours()).padStart(2, '0')
  const mm = String(dt.getMinutes()).padStart(2, '0')
  return `${hh}:${mm}`
}

export function formatWebdavStatus(
  view: WebDAVSyncView | null,
  feedback: { ok: boolean; text: string } | null
): { ok: boolean; text: string } | null {
  if (view?.syncing) return { ok: true, text: '同步中...' }
  if (feedback) return feedback
  if (view?.lastError) return { ok: false, text: view.lastError }
  const hm = formatSyncTimestamp(view?.lastSyncAt)
  if (hm) return { ok: true, text: `已同步 ${hm}` }
  return null
}

export function formatWebdavProbeFeedback(res: WebDAVTestResult): { ok: boolean; text: string } {
  if (res.ok) {
    const ms = Math.max(1, Math.round(res.latencyMs || 1))
    return { ok: true, text: `已连通 ${ms}ms` }
  }
  return { ok: false, text: res.message || '连接失败' }
}

export interface WebdavSyncSectionHandle {
  saveIfDirty: () => Promise<boolean>
}

interface Props {
  open: boolean
  onRestored: () => void
  onBusyChange?: (busy: boolean) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

const EMPTY_FORM: WebdavFormState = {
  enabled: false,
  url: '',
  hasUrl: false,
  username: '',
  hasUsername: false,
  password: '',
  hasPassword: false,
  syncPassword: '',
  hasSyncPassword: false,
  insecureSkipVerify: false,
}

export const WebdavSyncSection = forwardRef<WebdavSyncSectionHandle, Props>(
  ({ open, onRestored, onBusyChange, onToast }, ref) => {
    const [view, setView] = useState<WebDAVSyncView | null>(null)
    const [form, setForm] = useState<WebdavFormState>(EMPTY_FORM)
    const [dirty, setDirty] = useState(false)
    const [expanded, setExpanded] = useState(false)
    const [editing, setEditing] = useState(false)
    const [busyAction, setBusyAction] = useState<'' | 'test' | 'sync' | 'restore' | 'save' | 'clear'>('')
    const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null)

    const { confirm, dialogNode } = useActionDialogs()
    const mountedRef = useRef(true)
    const busyRef = useRef(false)
    const dirtyRef = useRef(false)
    const formRef = useRef<WebdavFormState>(EMPTY_FORM)

    formRef.current = form
    dirtyRef.current = dirty

    const setBusy = useCallback(
      (action: '' | 'test' | 'sync' | 'restore' | 'save' | 'clear') => {
        const nextBusy = action !== ''
        busyRef.current = nextBusy
        onBusyChange?.(nextBusy)
        if (mountedRef.current) setBusyAction(action)
      },
      [onBusyChange]
    )

    const applyViewToForm = useCallback((next: WebDAVSyncView) => {
      setView(next)
      setForm({
        enabled: Boolean(next.enabled),
        url: '',
        hasUrl: Boolean(next.hasUrl),
        username: '',
        hasUsername: Boolean(next.hasUsername),
        password: '',
        hasPassword: Boolean(next.hasPassword),
        syncPassword: '',
        hasSyncPassword: Boolean(next.hasSyncPassword),
        insecureSkipVerify: Boolean(next.insecureSkipVerify),
      })
      setDirty(false)
      if (next.configured) {
        setEditing(false)
        setExpanded(true)
      } else if (next.enabled || next.hasUrl) {
        setExpanded(true)
      }
    }, [])

    useEffect(() => {
      mountedRef.current = true
      return () => {
        mountedRef.current = false
        if (busyRef.current) onBusyChange?.(false)
      }
    }, [onBusyChange])

    useEffect(() => {
      if (!open) {
        setFeedback(null)
        setEditing(false)
        return
      }
      let cancelled = false
      void api
        .getWebdavConfig()
        .then((cfg) => {
          if (!cancelled && mountedRef.current && cfg) {
            applyViewToForm(cfg)
          }
        })
        .catch(() => {})
      const off = api.onEvent<WebDAVSyncView>('webdav:status', (incoming) => {
        if (!mountedRef.current || !incoming) return
        setView(incoming)
        if (!incoming.syncing && !incoming.lastError && incoming.lastSyncAt) {
          setFeedback(null)
        }
      })
      return () => {
        cancelled = true
        off()
      }
    }, [open, applyViewToForm])

    const patchForm = (p: Partial<WebdavFormState>) => {
      setForm((prev) => ({ ...prev, ...p }))
      setDirty(true)
      setFeedback(null)
    }

    useImperativeHandle(
      ref,
      () => ({
        saveIfDirty: async (): Promise<boolean> => {
          if (!dirtyRef.current) return true
          if (busyRef.current) return false
          const req = buildWebdavSaveRequest(formRef.current)
          setBusy('save')
          try {
            const saved = await api.saveWebdavConfig(req)
            if (mountedRef.current) {
              applyViewToForm(saved)
            }
            return true
          } catch (err) {
            const msg = errMsg(err)
            if (mountedRef.current) {
              setFeedback({ ok: false, text: msg })
              onToast(msg, 'error')
            }
            return false
          } finally {
            setBusy('')
          }
        },
      }),
      [applyViewToForm, onToast, setBusy]
    )

    const handleToggleAutoSync = async (nextEnabled: boolean) => {
      if (view?.configured && !editing) {
        if (busyRef.current) return
        const req = buildWebdavSaveRequest({ ...formRef.current, enabled: nextEnabled })
        setBusy('save')
        setFeedback(null)
        try {
          const saved = await api.saveWebdavConfig(req)
          if (mountedRef.current) {
            applyViewToForm(saved)
          }
        } catch (err) {
          const msg = errMsg(err)
          if (mountedRef.current) {
            setFeedback({ ok: false, text: msg })
            onToast(msg, 'error')
          }
        } finally {
          setBusy('')
        }
        return
      }
      patchForm({ enabled: nextEnabled })
      if (nextEnabled) setExpanded(true)
    }

    const handleSave = async () => {
      if (busyRef.current) return
      const req = buildWebdavSaveRequest(formRef.current)
      if (!req.url && !req.keepExistingUrl) {
        setFeedback({ ok: false, text: '请输入地址' })
        return
      }
      if (!req.syncPassword && !req.keepExistingSyncPassword) {
        setFeedback({ ok: false, text: '请设置同步密码' })
        return
      }
      setBusy('save')
      setFeedback(null)
      try {
        const saved = await api.saveWebdavConfig(req)
        if (mountedRef.current) {
          applyViewToForm(saved)
          setEditing(false)
          onToast('已保存')
        }
      } catch (err) {
        const msg = errMsg(err)
        if (mountedRef.current) {
          setFeedback({ ok: false, text: msg })
          onToast(msg, 'error')
        }
      } finally {
        setBusy('')
      }
    }

    const handleClear = async () => {
      if (busyRef.current) return
      const ok = await confirm({
        title: '清除配置',
        message: '确定清除已保存的 WebDAV 配置吗？',
        confirmLabel: '清除',
        danger: true,
      })
      if (!ok || !mountedRef.current) return
      setBusy('clear')
      setFeedback(null)
      try {
        const cleared = await api.clearWebdavConfig()
        if (mountedRef.current) {
          applyViewToForm(cleared)
          setEditing(false)
          onToast('已清除')
        }
      } catch (err) {
        const msg = errMsg(err)
        if (mountedRef.current) {
          setFeedback({ ok: false, text: msg })
          onToast(msg, 'error')
        }
      } finally {
        setBusy('')
      }
    }

    const handleTest = async () => {
      if (busyRef.current) return
      const req = buildWebdavSaveRequest(formRef.current)
      if (!req.url && !req.keepExistingUrl) {
        setFeedback({ ok: false, text: '请输入地址' })
        return
      }
      setBusy('test')
      setFeedback(null)
      try {
        const res = await api.testWebdavConnection(req)
        if (mountedRef.current) {
          setFeedback(formatWebdavProbeFeedback(res))
        }
      } catch (err) {
        if (mountedRef.current) {
          setFeedback({ ok: false, text: errMsg(err) })
        }
      } finally {
        setBusy('')
      }
    }

    const executeSync = async (forceOverwriteEmpty: boolean) => {
      const req = buildWebdavSaveRequest(formRef.current)
      if (!req.url && !req.keepExistingUrl) {
        setFeedback({ ok: false, text: '请输入地址' })
        return
      }
      if (!req.syncPassword && !req.keepExistingSyncPassword) {
        setFeedback({ ok: false, text: '请设置同步密码' })
        return
      }
      setBusy('sync')
      setFeedback(null)
      try {
        const saved = await api.syncWebdavNow(req, forceOverwriteEmpty)
        if (mountedRef.current) {
          applyViewToForm(saved)
          setEditing(false)
          onToast('已同步')
        }
      } catch (err) {
        const msg = errMsg(err)
        if (isRemoteExistsGuardError(msg) && !forceOverwriteEmpty) {
          setBusy('')
          const ok = await confirm({
            title: '覆盖云端备份',
            message: '云端已有备份，本地为空，确定覆盖吗？',
            confirmLabel: '覆盖',
            danger: true,
          })
          if (ok && mountedRef.current) {
            await executeSync(true)
          }
          return
        }
        if (mountedRef.current) {
          setFeedback({ ok: false, text: msg.replace(REMOTE_EXISTS_PREFIX, '') })
          onToast(msg.replace(REMOTE_EXISTS_PREFIX, ''), 'error')
        }
      } finally {
        setBusy('')
      }
    }

    const handleRestore = async () => {
      if (busyRef.current) return
      const req = buildWebdavSaveRequest(formRef.current)
      if (!req.url && !req.keepExistingUrl) {
        setFeedback({ ok: false, text: '请输入地址' })
        return
      }
      if (!req.syncPassword && !req.keepExistingSyncPassword) {
        setFeedback({ ok: false, text: '请输入同步密码' })
        return
      }
      const ok = await confirm({
        title: '恢复配置',
        message: '确定从 WebDAV 恢复配置吗？',
        confirmLabel: '恢复',
      })
      if (!ok || !mountedRef.current) return

      setBusy('restore')
      setFeedback(null)
      try {
        await api.restoreWebdavSync(req)
        if (mountedRef.current) {
          const latest = await api.getWebdavConfig().catch(() => null)
          if (latest && mountedRef.current) applyViewToForm(latest)
          setEditing(false)
          onToast('已恢复')
          onRestored()
        }
      } catch (err) {
        const msg = errMsg(err)
        if (mountedRef.current) {
          setFeedback({ ok: false, text: msg })
          onToast(msg, 'error')
        }
      } finally {
        setBusy('')
      }
    }

    const busy = busyAction !== '' || Boolean(view?.syncing)
    const status = formatWebdavStatus(view, feedback)
    const showBody = expanded
    const showHiddenCard = Boolean(view?.configured) && !editing

    return (
      <section className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <button
            type="button"
            onClick={() => setExpanded((v) => !v)}
            className="flex items-center gap-1.5 text-xs font-semibold text-sky-300 uppercase tracking-wider hover:text-sky-200 transition"
          >
            {showBody ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
            <Cloud className="w-3.5 h-3.5" />
            WebDAV 同步
          </button>
          <div className="flex items-center gap-2 min-w-0">
            {status && (
              <span
                className={`text-[11px] font-mono truncate max-w-[220px] ${
                  status.ok ? 'text-emerald-300' : 'text-rose-300'
                }`}
                title={status.text}
              >
                {status.text}
              </span>
            )}
          </div>
        </div>

        <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/70">
          <label className="flex items-center justify-between p-2.5 cursor-pointer">
            <span className="pr-3 text-xs text-ag-text">自动同步</span>
            <input
              type="checkbox"
              checked={form.enabled}
              disabled={busy}
              onChange={(e) => void handleToggleAutoSync(e.target.checked)}
              className="w-4 h-4 accent-indigo-500 shrink-0"
            />
          </label>

          {showBody && showHiddenCard && (
            <div className="flex flex-wrap items-center justify-between gap-2 p-2.5">
              <span className="inline-flex items-center gap-1.5 text-xs text-emerald-300">
                <Lock className="w-3.5 h-3.5 shrink-0" />
                已加密保存
              </span>
              <div className="flex flex-wrap items-center justify-end gap-1.5">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleTest()}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                >
                  {busyAction === 'test' && <Loader2 className="w-3 h-3 animate-spin" />}
                  测试连通
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleRestore()}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-200 text-xs font-medium transition disabled:opacity-45"
                >
                  {busyAction === 'restore' ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <CloudDownload className="w-3.5 h-3.5" />
                  )}
                  恢复
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void executeSync(false)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-200 text-xs font-medium transition disabled:opacity-45"
                >
                  {busyAction === 'sync' || view?.syncing ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <CloudUpload className="w-3.5 h-3.5" />
                  )}
                  立即同步
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setEditing(true)
                    setFeedback(null)
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                >
                  修改
                </button>
              </div>
            </div>
          )}

          {showBody && !showHiddenCard && (
            <div className="p-3 space-y-2.5">
              <div>
                <label className="block text-[11px] text-ag-muted mb-1">地址</label>
                <input
                  type="text"
                  disabled={busy}
                  value={form.url}
                  placeholder={form.hasUrl ? '已保存' : 'https://192.168.1.10:5006/1001ssh'}
                  onChange={(e) => patchForm({ url: e.target.value })}
                  className="ag-input font-mono py-1.5"
                />
              </div>

              <div className="grid grid-cols-2 gap-2.5">
                <div>
                  <label className="block text-[11px] text-ag-muted mb-1">账号</label>
                  <input
                    type="text"
                    disabled={busy}
                    value={form.username}
                    placeholder={form.hasUsername ? '已保存' : ''}
                    onChange={(e) => patchForm({ username: e.target.value })}
                    className="ag-input font-mono py-1.5"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-ag-muted mb-1">密码</label>
                  <input
                    type="password"
                    disabled={busy}
                    value={form.password}
                    placeholder={form.hasPassword ? '已保存' : ''}
                    onChange={(e) => patchForm({ password: e.target.value })}
                    className="ag-input font-mono py-1.5"
                  />
                </div>
              </div>

              <div className="grid grid-cols-12 gap-2.5 items-end">
                <div className="col-span-7">
                  <label className="block text-[11px] text-ag-muted mb-1">同步密码</label>
                  <input
                    type="password"
                    disabled={busy}
                    value={form.syncPassword}
                    placeholder={form.hasSyncPassword ? '已保存' : ''}
                    onChange={(e) => patchForm({ syncPassword: e.target.value })}
                    className="ag-input font-mono py-1.5"
                  />
                </div>
                <label className="col-span-5 flex items-center justify-end gap-2 pb-1.5 cursor-pointer select-none">
                  <span className="text-xs text-ag-muted">跳过证书校验</span>
                  <input
                    type="checkbox"
                    disabled={busy}
                    checked={form.insecureSkipVerify}
                    onChange={(e) => patchForm({ insecureSkipVerify: e.target.checked })}
                    className="w-4 h-4 accent-indigo-500 shrink-0"
                  />
                </label>
              </div>

              {view?.configured ? (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleClear()}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/35 text-rose-200 text-xs font-medium transition disabled:opacity-45"
                  >
                    {busyAction === 'clear' && <Loader2 className="w-3 h-3 animate-spin" />}
                    清除
                  </button>
                  <div className="flex flex-wrap items-center justify-end gap-2">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => {
                        if (view) applyViewToForm(view)
                        setEditing(false)
                        setFeedback(null)
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                    >
                      取消
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleTest()}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                    >
                      {busyAction === 'test' && <Loader2 className="w-3 h-3 animate-spin" />}
                      测试连通
                    </button>
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleSave()}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-200 text-xs font-medium transition disabled:opacity-45"
                    >
                      {busyAction === 'save' && <Loader2 className="w-3 h-3 animate-spin" />}
                      保存
                    </button>
                  </div>
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleTest()}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                  >
                    {busyAction === 'test' && <Loader2 className="w-3 h-3 animate-spin" />}
                    测试连通
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleRestore()}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-indigo-500/15 hover:bg-indigo-500/25 border border-indigo-500/35 text-indigo-200 text-xs font-medium transition disabled:opacity-45"
                  >
                    {busyAction === 'restore' ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <CloudDownload className="w-3.5 h-3.5" />
                    )}
                    恢复
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleSave()}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-xs font-medium transition disabled:opacity-45"
                  >
                    {busyAction === 'save' && <Loader2 className="w-3 h-3 animate-spin" />}
                    保存
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void executeSync(false)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-200 text-xs font-medium transition disabled:opacity-45"
                  >
                    {busyAction === 'sync' || view?.syncing ? (
                      <Loader2 className="w-3 h-3 animate-spin" />
                    ) : (
                      <CloudUpload className="w-3.5 h-3.5" />
                    )}
                    立即同步
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
        {dialogNode}
      </section>
    )
  }
)

WebdavSyncSection.displayName = 'WebdavSyncSection'
