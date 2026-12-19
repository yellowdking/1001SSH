import React, { useEffect, useRef, useState } from 'react'
import { AlertCircle, KeyRound, Loader2, Lock, Unlock } from 'lucide-react'
import type { VaultLockState, VaultSecurityInfo } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

const AUTO_LOCK_OPTIONS = [
  { minutes: 0, label: '不自动' },
  { minutes: 1, label: '1 分钟' },
  { minutes: 5, label: '5 分钟' },
  { minutes: 15, label: '15 分钟' },
  { minutes: 30, label: '30 分钟' },
  { minutes: 60, label: '60 分钟' },
] as const

interface Props {
  securityInfo: VaultSecurityInfo | null
  lockState: VaultLockState | null
  activeSessionCount?: number
  autoLockMinutes: number
  onAutoLockChange: (minutes: number) => Promise<void> | void
  onLockStateChanged: () => void
  onLocked?: () => void
  onBusyChange?: (busy: boolean) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const VaultPasswordSection: React.FC<Props> = ({
  lockState,
  autoLockMinutes,
  onAutoLockChange,
  onLockStateChanged,
  onLocked,
  onBusyChange,
  onToast,
}) => {
  const hasPassword = !!lockState?.hasPassword

  const [action, setAction] = useState<'none' | 'set' | 'change' | 'remove'>('none')
  const [currentPwd, setCurrentPwd] = useState('')
  const [newPwd, setNewPwd] = useState('')
  const [confirmPwd, setConfirmPwd] = useState('')
  const [busy, setBusy] = useState(false)
  const [locking, setLocking] = useState(false)
  const [error, setError] = useState('')

  const mountedRef = useRef(true)
  const busyRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (busyRef.current) onBusyChange?.(false)
    }
  }, [onBusyChange])

  const reset = (force = false) => {
    if (!force && busyRef.current) return
    setAction('none')
    setCurrentPwd('')
    setNewPwd('')
    setConfirmPwd('')
    setError('')
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busyRef.current) return
    setError('')

    if (action === 'set' || action === 'change') {
      if (action === 'change' && !currentPwd) return setError('请输入当前密码')
      if (!newPwd) return setError('请输入新密码')
      if (newPwd !== confirmPwd) return setError('两次输入的新密码不一致')
    } else if (action === 'remove') {
      if (!currentPwd) return setError('请输入当前密码')
    }

    busyRef.current = true
    setBusy(true)
    onBusyChange?.(true)
    try {
      const cur = action === 'set' ? '' : currentPwd
      const next = action === 'remove' ? '' : newPwd
      await api.setVaultPassword(cur, next)
      if (action === 'set' && (autoLockMinutes || 0) <= 0) {
        await onAutoLockChange(5)
      }
      onLockStateChanged()
      if (!mountedRef.current) return
      if (action === 'set') onToast('已开启软件锁定')
      else if (action === 'change') onToast('锁定密码已修改')
      else onToast('已关闭软件锁定')
      reset(true)
    } catch (err) {
      if (mountedRef.current) setError(errMsg(err))
    } finally {
      busyRef.current = false
      onBusyChange?.(false)
      if (mountedRef.current) setBusy(false)
    }
  }

  const executeLock = async () => {
    if (busyRef.current || !hasPassword) return
    setError('')
    busyRef.current = true
    setBusy(true)
    setLocking(true)
    onBusyChange?.(true)
    try {
      await api.lockApp()
      if (mountedRef.current) onToast('已锁定')
      if (onLocked) onLocked()
      else onLockStateChanged()
    } catch (err) {
      const msg = errMsg(err)
      if (mountedRef.current) {
        setError(msg)
        onToast(msg, 'error')
      }
    } finally {
      busyRef.current = false
      onBusyChange?.(false)
      if (mountedRef.current) {
        setBusy(false)
        setLocking(false)
      }
    }
  }

  const handleLockClick = () => {
    if (busyRef.current || !hasPassword) return
    void executeLock()
  }

  return (
    <section className="space-y-2.5">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300 uppercase tracking-wider">
          <Lock className="w-3.5 h-3.5" />
          软件锁定
        </div>
        <span
          className={`text-[11px] px-2 py-0.5 rounded border ${
            hasPassword
              ? 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30'
              : 'bg-ag-elevated text-ag-muted border-ag-border'
          }`}
        >
          {hasPassword ? '已开启' : '未开启'}
        </span>
      </div>

      <div className="rounded-xl bg-ag-input border border-ag-border p-3.5 space-y-3">
        {action === 'none' ? (
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center gap-2">
              {!hasPassword ? (
                <button type="button" disabled={busy} onClick={() => setAction('set')} className="ag-btn-secondary text-xs py-1.5 px-3">
                  <KeyRound className="w-3.5 h-3.5 text-indigo-400" />设置锁定密码
                </button>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleLockClick}
                    className="ag-btn-secondary text-xs py-1.5 px-3 border-amber-500/35 text-amber-200 hover:bg-amber-500/15"
                  >
                    {locking ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Lock className="w-3.5 h-3.5 text-amber-400" />}
                    {locking ? '正在锁定...' : '立即锁定'}
                  </button>
                  <button type="button" disabled={busy} onClick={() => setAction('change')} className="ag-btn-secondary text-xs py-1.5 px-3">
                    <KeyRound className="w-3.5 h-3.5 text-indigo-400" />修改密码
                  </button>
                  <button type="button" disabled={busy} onClick={() => setAction('remove')} className="ag-btn-ghost text-xs text-rose-300 hover:text-rose-200">
                    <Unlock className="w-3.5 h-3.5" />关闭密码
                  </button>
                </>
              )}
            </div>
            {hasPassword && (
              <div className="pt-2.5 border-t border-ag-border/70 flex items-center justify-between gap-2">
                <span className="text-xs text-ag-muted shrink-0">自动锁定</span>
                <div className="flex flex-wrap items-center justify-end gap-1">
                  {AUTO_LOCK_OPTIONS.map((opt) => {
                    const active = (autoLockMinutes || 0) === opt.minutes
                    return (
                      <button
                        key={opt.minutes}
                        type="button"
                        disabled={busy}
                        onClick={() => onAutoLockChange(opt.minutes)}
                        className={`px-2 py-1 rounded-md text-[11px] font-medium border transition disabled:opacity-45 ${
                          active
                            ? 'bg-indigo-500/20 text-indigo-200 border-indigo-500/40'
                            : 'bg-ag-elevated text-ag-muted border-ag-border hover:text-ag-text'
                        }`}
                      >
                        {opt.label}
                      </button>
                    )
                  })}
                </div>
              </div>
            )}
            {error && (
              <div className="flex items-center gap-1.5 text-xs text-rose-300">
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                <span className="break-all">{error}</span>
              </div>
            )}
          </div>
        ) : (
          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-2.5 pt-1">
            {(action === 'change' || action === 'remove') && (
              <input
                type="password"
                autoFocus
                disabled={busy}
                className="ag-input font-mono text-xs py-1.5 disabled:opacity-60"
                placeholder="输入当前密码"
                value={currentPwd}
                onChange={(e) => { setCurrentPwd(e.target.value); setError('') }}
              />
            )}
            {(action === 'set' || action === 'change') && (
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="password"
                  autoFocus={action === 'set'}
                  disabled={busy}
                  className="ag-input font-mono text-xs py-1.5 disabled:opacity-60"
                  placeholder="输入新密码"
                  value={newPwd}
                  onChange={(e) => { setNewPwd(e.target.value); setError('') }}
                />
                <input
                  type="password"
                  disabled={busy}
                  className="ag-input font-mono text-xs py-1.5 disabled:opacity-60"
                  placeholder="再次确认新密码"
                  value={confirmPwd}
                  onChange={(e) => { setConfirmPwd(e.target.value); setError('') }}
                />
              </div>
            )}

            {error && (
              <div className="flex items-center gap-1.5 text-xs text-rose-300">
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                <span className="break-all">{error}</span>
              </div>
            )}

            <div className="flex items-center justify-end gap-2 pt-1">
              <button type="button" onClick={() => reset()} disabled={busy} className="ag-btn-ghost text-xs py-1">
                取消
              </button>
              <button type="submit" disabled={busy} className="ag-btn-primary text-xs py-1.5 px-3">
                {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                {action === 'remove' ? '确认关闭' : action === 'change' ? '确认修改' : '确认开启'}
              </button>
            </div>
          </form>
        )}
      </div>
    </section>
  )
}
