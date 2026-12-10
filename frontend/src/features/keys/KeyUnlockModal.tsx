import React, { useEffect, useMemo, useRef, useState } from 'react'
import { AlertCircle, CheckCircle2, Eye, EyeOff, KeyRound, Loader2, LockOpen, Server, X } from 'lucide-react'
import type { KeyDeployResult, ServerView, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { ModalShell } from '../../shared/ModalShell'

interface Props {
  open: boolean
  sshKey: SSHKeyMeta | null
  servers: ServerView[]
  onClose: () => void
  onUnlocked: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const KeyUnlockModal: React.FC<Props> = ({ open, sshKey, servers, onClose, onUnlocked, onToast }) => {
  const boundMainServers = useMemo(
    () => (sshKey ? servers.filter((s) => s.authType !== 'password' && s.sshKeyId === sshKey.id) : []),
    [servers, sshKey],
  )
  const boundJumpOnlyServers = useMemo(
    () =>
      sshKey
        ? servers.filter(
            (s) =>
              !(s.authType !== 'password' && s.sshKeyId === sshKey.id) &&
              s.jumpHost?.mode === 'custom' &&
              s.jumpHost.authType !== 'password' &&
              s.jumpHost.sshKeyId === sshKey.id,
          )
        : [],
    [servers, sshKey],
  )

  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [busy, setBusy] = useState(false)
  const [results, setResults] = useState<KeyDeployResult[] | null>(null)
  const mountedRef = useRef(true)
  const busyRef = useRef(false)
  const reqGenRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      reqGenRef.current++
      busyRef.current = false
    }
  }, [])

  useEffect(() => {
    if (open && sshKey) {
      reqGenRef.current++
      busyRef.current = false
      setBusy(false)
      setSelectedIds(boundMainServers.map((s) => s.id))
      setPassword('')
      setConfirmPassword('')
      setShowPassword(false)
      setResults(null)
    }
  }, [open, sshKey?.id, boundMainServers])

  if (!sshKey) return null

  const hasNewline = /[\r\n\0]/.test(password)
  const mismatch = confirmPassword.length > 0 && password !== confirmPassword
  const passwordValid = password.length > 0 && password === confirmPassword && !hasNewline
  const allSelected = boundMainServers.length > 0 && selectedIds.length === boundMainServers.length

  const toggleOne = (id: string) => {
    if (busyRef.current) return
    setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
  }
  const toggleAll = () => {
    if (busyRef.current) return
    setSelectedIds(allSelected ? [] : boundMainServers.map((s) => s.id))
  }
  const handleClose = () => {
    if (busyRef.current || busy) return
    onClose()
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedIds.length || !passwordValid || busyRef.current) return
    const gen = ++reqGenRef.current
    const targetKeyId = sshKey.id
    busyRef.current = true
    setBusy(true)
    setResults(null)
    try {
      const res = await api.unlockSSHKeyToPassword(targetKeyId, selectedIds, password)
      if (!mountedRef.current || reqGenRef.current !== gen) return
      setResults(res)
      const ok = res.filter((r) => r.ok).length
      const fail = res.length - ok
      onUnlocked()
      onToast(fail === 0 ? '已恢复密码登录' : `完成：${ok} 成功，${fail} 失败`, fail === 0 ? 'info' : 'error')
      if (fail === 0 && ok >= boundMainServers.length && boundJumpOnlyServers.length === 0) {
        onClose()
      }
    } catch (err) {
      if (!mountedRef.current || reqGenRef.current !== gen) return
      onToast(errMsg(err), 'error')
    } finally {
      if (reqGenRef.current === gen) {
        busyRef.current = false
        if (mountedRef.current) setBusy(false)
      }
    }
  }

  return (
    <ModalShell open={open} onClose={handleClose}>
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="w-full max-w-lg rounded-2xl bg-ag-panel border border-ag-borderStrong shadow-ag overflow-hidden flex flex-col max-h-[85vh]"
      >
        <div className="px-5 py-4 border-b border-ag-border flex items-center justify-between bg-ag-sidebar">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-300 shrink-0">
              <LockOpen className="w-4 h-4" />
            </div>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-ag-text truncate">解锁密钥</h3>
              <p className="text-[11px] text-ag-muted flex items-center gap-1.5 truncate">
                <KeyRound className="w-3 h-3 text-indigo-400 shrink-0" />
                <span className="truncate">{sshKey.name}</span>
              </p>
            </div>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={handleClose}
            aria-label="关闭解锁密钥窗口"
            className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {boundMainServers.length === 0 ? (
            <div className="rounded-xl bg-ag-input border border-dashed border-ag-border py-8 text-center">
              <Server className="w-7 h-7 text-ag-subtle mx-auto mb-2" />
              <p className="text-xs text-ag-muted">暂无可恢复的关联主机</p>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs text-ag-muted">关联主机 ({selectedIds.length}/{boundMainServers.length})</span>
                <button
                  type="button"
                  disabled={busy}
                  onClick={toggleAll}
                  className="text-xs text-indigo-400 hover:text-indigo-300 disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  {allSelected ? '取消全选' : '全选'}
                </button>
              </div>
              <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/70 max-h-44 overflow-y-auto">
                {boundMainServers.map((s) => (
                  <label key={s.id} className="flex items-center gap-3 px-3.5 py-2.5 cursor-pointer hover:bg-ag-hover/40">
                    <input
                      type="checkbox"
                      checked={selectedIds.includes(s.id)}
                      disabled={busy}
                      onChange={() => toggleOne(s.id)}
                      className="w-4 h-4 accent-indigo-500 shrink-0"
                    />
                    <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: s.color || '#6366f1' }} />
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-medium text-ag-text truncate">{s.name}</div>
                      <div className="text-[11px] font-mono text-ag-subtle truncate">{s.username}@{s.host}:{s.port}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="space-y-3 pt-1">
                <div>
                  <label className="block text-xs text-ag-muted mb-1">新密码</label>
                  <div className="relative">
                    <input
                      type={showPassword ? 'text' : 'password'}
                      autoFocus
                      disabled={busy}
                      placeholder="输入新登录密码"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="ag-input text-xs pr-9 disabled:opacity-60"
                    />
                    <button
                      type="button"
                      tabIndex={-1}
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? '隐藏密码' : '显示密码'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-ag-muted hover:text-ag-text"
                    >
                      {showPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                </div>
                <div>
                  <label className="block text-xs text-ag-muted mb-1">确认密码</label>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    disabled={busy}
                    placeholder="再次输入密码"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="ag-input text-xs disabled:opacity-60"
                  />
                  {mismatch && <p className="mt-1 text-[11px] text-rose-400">两次密码不一致</p>}
                  {hasNewline && <p className="mt-1 text-[11px] text-rose-400">密码不能包含换行或空字符</p>}
                </div>
              </div>
            </>
          )}

          {boundJumpOnlyServers.length > 0 && (
            <div className="rounded-xl bg-amber-500/10 border border-amber-500/25 px-3 py-2 text-xs text-amber-200">
              跳板机关联：{boundJumpOnlyServers.map((s) => s.name).join('、')}（请在编辑服务器中修改）
            </div>
          )}

          {results && results.length > 0 && (
            <div className="space-y-1.5 max-h-36 overflow-y-auto">
              {results.map((r) => (
                <div
                  key={r.serverId}
                  className={`flex items-start gap-2 rounded-xl px-3 py-2 text-xs border ${
                    r.ok ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-200' : 'bg-rose-500/10 border-rose-500/25 text-rose-200'
                  }`}
                >
                  {r.ok ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  ) : (
                    <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  )}
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{r.serverName}</span> · <span className="break-all opacity-90">{r.message}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 border-t border-ag-border flex justify-end gap-2 bg-ag-sidebar">
          <button
            type="button"
            disabled={busy}
            onClick={handleClose}
            className="ag-btn-ghost disabled:opacity-40 disabled:cursor-not-allowed"
          >
            关闭
          </button>
          <button
            type="submit"
            disabled={busy || !selectedIds.length || !passwordValid}
            className="ag-btn-primary"
          >
            {busy ? <Loader2 className="w-4 h-4 animate-spin" /> : <LockOpen className="w-4 h-4" />}
            {busy ? '处理中...' : '恢复密码登录'}
          </button>
        </div>
      </form>
    </ModalShell>
  )
}
