import React, { useEffect, useRef, useState } from 'react'
import {
  AlertTriangle, Check, ChevronDown, ChevronRight, Copy, Edit3,
  Eye, EyeOff, Loader2, RotateCcw, Save, Server, Wifi,
} from 'lucide-react'
import type { SyncPingInfo, SyncRelayStatus } from '../../syncTypes'
import { useCopyFeedback } from '../../shared/hooks/useCopyFeedback'
import { errMsg, isMacPlatform } from '../../shared/utils/errors'
import {
  advanceUnlockTap,
  applySyncInputPaste,
  certExpiryAlert,
  formatPingSummary,
  formatRelaySummary,
  normalizeSynctoolUri,
  redactSyncUri,
} from './syncUri'
import { api } from '../../wailsApi'
import { ModalShell } from '../../shared/ModalShell'

interface Props {
  relay: SyncRelayStatus | null
  localDeviceLabel: string
  onRelayUpdated: (next: SyncRelayStatus) => void
  onDeviceLabelSaved: (label: string) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

const DOCKER_DEPLOY_CMD = [
  'docker run --rm -v synctool_data:/data bbplin/synctool:latest init --public-host <公网IP>',
  'docker run -d --name synctool-relay --restart unless-stopped -p 54843:54843 -e SYNCTOOL_SPOOL_EPHEMERAL_WRAP=true -v synctool_data:/data bbplin/synctool:latest',
].join('\n')

export const SyncRelayBar: React.FC<Props> = ({
  relay,
  localDeviceLabel,
  onRelayUpdated,
  onDeviceLabelSaved,
  onToast,
}) => {
  const [customUriInput, setCustomUriInput] = useState('')
  const [showSecret, setShowSecret] = useState(false)
  const [showCustomForm, setShowCustomForm] = useState(false)
  const [showGuide, setShowGuide] = useState(false)
  const [savingRelay, setSavingRelay] = useState(false)
  const [testing, setTesting] = useState(false)
  const [pingInfo, setPingInfo] = useState<SyncPingInfo | null>(null)
  const [pingError, setPingError] = useState('')

  const [editingLabel, setEditingLabel] = useState(false)
  const [labelDraft, setLabelDraft] = useState(localDeviceLabel)
  const [savingLabel, setSavingLabel] = useState(false)

  const [unlockOpen, setUnlockOpen] = useState(false)
  const [unlockCode, setUnlockCode] = useState('')
  const [unlockError, setUnlockError] = useState('')
  const [unlocking, setUnlocking] = useState(false)

  const { copied, copy } = useCopyFeedback()
  const mountedRef = useRef(true)
  const testReqIdRef = useRef(0)
  const tapStateRef = useRef({ count: 0, lastTapTs: 0 })
  const unlockingRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      testReqIdRef.current++
      unlockingRef.current = false
    }
  }, [])

  useEffect(() => {
    if (!editingLabel) setLabelDraft(localDeviceLabel)
  }, [localDeviceLabel, editingLabel])

  useEffect(() => {
    if (relay?.mode === 'default') {
      tapStateRef.current = { count: 0, lastTapTs: 0 }
    }
  }, [relay?.mode])

  const mode = relay?.mode ?? 'disabled'
  const isCustom = mode === 'custom'
  const isDefault = mode === 'default'
  const resetRelayTitle = relay?.officialUnlocked ? '恢复官方默认中继' : '清除自定义中继'
  const certAlert = certExpiryAlert(
    pingInfo?.certExpiresAt || relay?.certExpiresAt,
    Boolean(pingInfo?.certRotateRecommended || relay?.certRotateRecommended)
  )

  const handleRelayHeaderClick = () => {
    if (isDefault) {
      tapStateRef.current = { count: 0, lastTapTs: 0 }
      return
    }
    const next = advanceUnlockTap(
      tapStateRef.current.count,
      tapStateRef.current.lastTapTs,
      Date.now()
    )
    tapStateRef.current = { count: next.count, lastTapTs: next.lastTapTs }
    if (next.triggered) {
      setUnlockCode('')
      setUnlockError('')
      setUnlockOpen(true)
    }
  }

  const handleCloseUnlock = () => {
    if (unlockingRef.current) return
    setUnlockOpen(false)
    setUnlockCode('')
    setUnlockError('')
  }

  const handleSubmitUnlock = async (e: React.FormEvent) => {
    e.preventDefault()
    if (unlockingRef.current) return
    unlockingRef.current = true
    setUnlocking(true)
    setUnlockError('')
    try {
      const updated = await api.unlockOfficialSyncRelay(unlockCode)
      if (!mountedRef.current) return
      setCustomUriInput('')
      setShowSecret(false)
      setShowCustomForm(false)
      setPingInfo(null)
      setPingError('')
      setUnlockCode('')
      setUnlockError('')
      setUnlockOpen(false)
      onRelayUpdated(updated)
      onToast('已启用官方默认中继')
    } catch (err) {
      if (!mountedRef.current) return
      const msg = errMsg(err) || '口令错误'
      setUnlockError(msg)
      onToast(msg, 'error')
    } finally {
      unlockingRef.current = false
      if (mountedRef.current) setUnlocking(false)
    }
  }

  const handleTest = async () => {
    const reqId = ++testReqIdRef.current
    setTesting(true)
    setPingError('')
    try {
      const info = await api.testSyncRelay(normalizeSynctoolUri(customUriInput))
      if (!mountedRef.current || testReqIdRef.current !== reqId) return
      setPingInfo(info)
    } catch (err) {
      if (!mountedRef.current || testReqIdRef.current !== reqId) return
      setPingInfo(null)
      setPingError(redactSyncUri(errMsg(err)))
    } finally {
      if (mountedRef.current && testReqIdRef.current === reqId) setTesting(false)
    }
  }

  const handleSaveCustomRelay = async () => {
    const trimmed = normalizeSynctoolUri(customUriInput)
    if (!trimmed) {
      onToast('请粘贴完整的 synctool://relay?...#k=... 链接', 'error')
      return
    }
    setSavingRelay(true)
    try {
      const updated = await api.setCustomSyncRelay(trimmed)
      if (!mountedRef.current) return
      setCustomUriInput('')
      setShowSecret(false)
      setShowCustomForm(false)
      setPingInfo(null)
      setPingError('')
      onRelayUpdated(updated)
      onToast('自定义中继已保存')
    } catch (err) {
      if (mountedRef.current) onToast(redactSyncUri(errMsg(err)), 'error')
    } finally {
      if (mountedRef.current) setSavingRelay(false)
    }
  }

  const handleResetDefaultRelay = async () => {
    setSavingRelay(true)
    try {
      const updated = await api.setCustomSyncRelay('')
      if (!mountedRef.current) return
      setCustomUriInput('')
      setShowSecret(false)
      setShowCustomForm(false)
      setPingInfo(null)
      setPingError('')
      onRelayUpdated(updated)
      onToast(updated.mode === 'default' ? '已恢复官方默认中继' : '已清除自定义中继')
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setSavingRelay(false)
    }
  }

  const handleSaveLabel = async (e: React.FormEvent) => {
    e.preventDefault()
    const next = labelDraft.trim()
    if (!next) {
      onToast('设备名称不能为空', 'error')
      return
    }
    setSavingLabel(true)
    try {
      await api.setSyncDeviceLabel(next)
      if (!mountedRef.current) return
      setEditingLabel(false)
      onDeviceLabelSaved(next)
      onToast('设备名称已更新')
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setSavingLabel(false)
    }
  }

  const handleCopyDocker = async () => {
    const ok = await copy(DOCKER_DEPLOY_CMD)
    if (ok) onToast('Docker 部署命令已复制')
    else onToast('复制失败，请手动复制', 'error')
  }

  const relaySummary = formatRelaySummary(relay)
  const customEndpointDisplay = isCustom && relaySummary !== '自定义中继' ? relaySummary : ''

  return (
    <div className="rounded-xl bg-[#0d111a] border border-ag-border p-3 space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
        <div
          onClick={handleRelayHeaderClick}
          className={`flex items-center gap-1.5 min-w-0 select-none ${
            !isDefault ? 'cursor-pointer' : ''
          }`}
        >
          <Server className={`w-3.5 h-3.5 shrink-0 ${isDefault || isCustom ? 'text-indigo-300' : 'text-slate-400'}`} />
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] font-medium shrink-0 ${
              isCustom
                ? 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                : isDefault
                  ? 'bg-indigo-500/15 text-indigo-300 border border-indigo-500/30'
                  : 'bg-slate-500/15 text-slate-300 border border-slate-500/30'
            }`}
          >
            {isCustom ? '自定义中继' : isDefault ? '官方默认中继' : '未配置中继'}
          </span>
          {customEndpointDisplay && (
            <span className="font-mono text-ag-muted truncate" title={customEndpointDisplay}>
              {customEndpointDisplay}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            disabled={testing}
            onClick={() => void handleTest()}
            className="px-2 py-1 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-[11px] text-ag-text flex items-center gap-1 transition disabled:opacity-50"
          >
            {testing ? <Loader2 className="w-3 h-3 animate-spin" /> : <Wifi className="w-3 h-3 text-cyan-300" />}
            连接测试
          </button>
          <button
            type="button"
            onClick={() => setShowCustomForm((v) => !v)}
            className="px-2 py-1 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-[11px] text-ag-muted hover:text-ag-text transition"
          >
            {showCustomForm ? '收起' : isCustom ? '更换中继' : '自定义中继'}
          </button>
          {isCustom && (
            <button
              type="button"
              disabled={savingRelay}
              onClick={() => void handleResetDefaultRelay()}
              title={resetRelayTitle}
              className="p-1 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-muted hover:text-ag-text disabled:opacity-50"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="flex items-center justify-between gap-2 text-[11px] pt-0.5 border-t border-ag-border/60">
        {editingLabel ? (
          <form onSubmit={(e) => void handleSaveLabel(e)} className="flex items-center gap-1.5 flex-1">
            <span className="text-ag-muted shrink-0">本机名称：</span>
            <input
              type="text"
              autoFocus
              maxLength={48}
              value={labelDraft}
              onChange={(e) => setLabelDraft(e.target.value)}
              className="flex-1 min-w-0 rounded-md bg-[#0b0d12] border border-indigo-500/50 px-2 py-1 text-xs text-ag-text focus:outline-none"
            />
            <button type="submit" disabled={savingLabel} className="px-2 py-1 rounded-md bg-indigo-500 hover:bg-indigo-400 text-white text-[11px]">
              保存
            </button>
            <button type="button" onClick={() => setEditingLabel(false)} className="px-2 py-1 rounded-md text-ag-muted hover:text-ag-text text-[11px]">
              取消
            </button>
          </form>
        ) : (
          <div className="flex items-center justify-between w-full gap-2">
            <span className="text-ag-muted truncate">
              本机名称：<strong className="text-ag-text font-medium">{localDeviceLabel || (isMacPlatform() ? 'Mac' : 'Windows PC')}</strong>
            </span>
            <button
              type="button"
              onClick={() => setEditingLabel(true)}
              className="inline-flex items-center gap-1 text-[10px] text-indigo-300 hover:text-indigo-200"
            >
              <Edit3 className="w-3 h-3" />
              修改名称
            </button>
          </div>
        )}
      </div>

      {pingInfo && (
        <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/25 px-2.5 py-1.5 text-[11px] text-emerald-200 font-mono">
          {formatPingSummary(pingInfo.rttMs)}
        </div>
      )}
      {pingError && (
        <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 px-2.5 py-1.5 text-[11px] text-rose-200 break-all">
          连接失败：{pingError}
        </div>
      )}

      {certAlert.level !== 'none' && (
        <div
          className={`rounded-lg px-2.5 py-2 flex items-start gap-2 text-[11px] leading-relaxed border ${
            certAlert.level === 'urgent'
              ? 'bg-rose-500/15 border-rose-500/40 text-rose-200'
              : 'bg-amber-500/10 border-amber-500/35 text-amber-200'
          }`}
        >
          <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span>
            中继证书{certAlert.daysLeft !== null ? `剩余 ${certAlert.daysLeft} 天到期（${certAlert.formattedDate}）` : '即将到期'}
          </span>
        </div>
      )}

      {showCustomForm && (
        <div className="space-y-2 pt-1 border-t border-ag-border/70">
          {isCustom && relay?.redactedUri && (
            <div className="text-[10px] font-mono text-ag-muted truncate" title={redactSyncUri(relay.redactedUri)}>
              当前已保存：{redactSyncUri(relay.redactedUri)}
            </div>
          )}
          <div className="flex items-center gap-1.5">
            <div className="relative flex-1 min-w-0">
              <input
                type={showSecret ? 'text' : 'password'}
                autoComplete="off"
                spellCheck={false}
                value={customUriInput}
                onChange={(e) => {
                  testReqIdRef.current++
                  setTesting(false)
                  setCustomUriInput(normalizeSynctoolUri(e.target.value))
                  setPingInfo(null)
                  setPingError('')
                }}
                onPaste={(e) => {
                  const pasted = e.clipboardData?.getData('text')
                  if (!pasted) return
                  if (/[\r\n]/.test(pasted) || /^synctool:\/\//i.test(pasted.trim())) {
                    e.preventDefault()
                    testReqIdRef.current++
                    setTesting(false)
                    setCustomUriInput(
                      applySyncInputPaste(
                        customUriInput,
                        pasted,
                        e.currentTarget.selectionStart,
                        e.currentTarget.selectionEnd,
                        normalizeSynctoolUri
                      )
                    )
                    setPingInfo(null)
                    setPingError('')
                  }
                }}
                placeholder="synctool://relay?...#k=..."
                aria-label="自定义中继地址"
                className="w-full rounded-lg bg-[#0b0d12] border border-ag-border pl-2.5 pr-8 py-1.5 font-mono text-xs text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-indigo-500/60"
              />
              <button
                type="button"
                onClick={() => setShowSecret((v) => !v)}
                aria-label={showSecret ? '隐藏访问密钥' : '显示访问密钥'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-ag-muted hover:text-ag-text"
              >
                {showSecret ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
              </button>
            </div>
            <button
              type="button"
              disabled={savingRelay || !customUriInput.trim()}
              onClick={() => void handleSaveCustomRelay()}
              className="px-2.5 py-1.5 rounded-lg bg-indigo-500 hover:bg-indigo-400 text-xs text-white font-medium flex items-center gap-1 shrink-0 disabled:opacity-50"
            >
              {savingRelay ? <Loader2 className="w-3 h-3 animate-spin" /> : <Save className="w-3 h-3" />}
              保存
            </button>
          </div>
        </div>
      )}

      <div>
        <button
          type="button"
          onClick={() => setShowGuide((v) => !v)}
          className="flex items-center gap-1 text-[10px] text-ag-muted hover:text-ag-text transition"
        >
          {showGuide ? <ChevronDown className="w-3 h-3" /> : <ChevronRight className="w-3 h-3" />}
          <span>自建中继</span>
        </button>
        {showGuide && (
          <div className="mt-1.5 rounded-lg bg-[#090c12] border border-ag-border/80 p-2.5 flex items-start gap-2">
            <pre className="flex-1 min-w-0 font-mono text-[10px] text-cyan-300 whitespace-pre-wrap break-all select-all leading-relaxed">
              {DOCKER_DEPLOY_CMD}
            </pre>
            <button
              type="button"
              onClick={() => void handleCopyDocker()}
              title="复制部署命令"
              className="p-1 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0"
            >
              {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            </button>
          </div>
        )}
      </div>

      <ModalShell open={unlockOpen} onClose={handleCloseUnlock} zIndexClass="z-[70]" backdropClassName="bg-black/75">
        <form
          onSubmit={(e) => void handleSubmitUnlock(e)}
          className="w-full max-w-sm rounded-2xl bg-ag-panel border border-ag-borderStrong shadow-ag overflow-hidden"
        >
          <div className="px-5 py-3.5 border-b border-ag-border bg-[#11151f]">
            <h3 className="text-sm font-semibold text-ag-text">启用官方中继</h3>
          </div>
          <div className="p-5 space-y-2.5">
            <input
              type="password"
              autoFocus
              autoComplete="off"
              spellCheck={false}
              disabled={unlocking}
              value={unlockCode}
              placeholder="请输入口令"
              onChange={(e) => {
                setUnlockCode(e.target.value)
                if (unlockError) setUnlockError('')
              }}
              className="ag-input font-mono text-xs"
            />
            {unlockError && <p className="text-xs text-rose-300">{unlockError}</p>}
          </div>
          <div className="px-5 py-3.5 border-t border-ag-border bg-[#11151f] flex justify-end gap-2">
            <button type="button" disabled={unlocking} onClick={handleCloseUnlock} className="ag-btn-ghost text-xs">
              取消
            </button>
            <button type="submit" disabled={unlocking} className="ag-btn-primary text-xs">
              {unlocking && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              确定
            </button>
          </div>
        </form>
      </ModalShell>
    </div>
  )
}
