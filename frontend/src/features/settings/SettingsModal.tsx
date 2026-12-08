import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Check, Palette, RefreshCw, Settings, X } from 'lucide-react'
import type { SyncRelayStatus } from '../../syncTypes'
import type { AppSettings, UpdateCheckResult, VaultLockState, VaultSecurityInfo } from '../../types'
import { errMsg } from '../../shared/utils/errors'
import { applyDomSkin, BUILTIN_SKINS, normalizeSkinId, type SkinId } from '../../shared/theme/skins'
import { formatRelaySummary } from '../sync/syncUri'
import { api } from '../../wailsApi'
import { ModalShell } from '../../shared/ModalShell'
import { AppProxySection } from './AppProxySection'
import { SettingsToggles } from './SettingsToggles'
import { SshCacheSection } from './SshCacheSection'
import { UpdateCheckSection } from './UpdateCheckSection'
import { DiagnosticsSection } from '../diagnostics/DiagnosticsSection'
import { SnapshotsSection } from '../snapshots/SnapshotsSection'
import { VaultPasswordSection } from '../lock/VaultPasswordSection'

interface SettingsModalProps {
  open: boolean
  settings: AppSettings
  settingsReloadSeq?: number
  securityInfo: VaultSecurityInfo | null
  lockState: VaultLockState | null
  activeSessionCount: number
  appVersion: string
  updateInfo: UpdateCheckResult | null
  onUpdateFound: (info: UpdateCheckResult) => void
  onClose: () => void
  onOpenSync: () => void
  onSelectSkin?: (skinId: SkinId) => void
  onSaved: (next: AppSettings) => void
  onLockStateChanged: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  open,
  settings,
  settingsReloadSeq = 0,
  securityInfo,
  lockState,
  activeSessionCount,
  appVersion,
  updateInfo,
  onUpdateFound,
  onClose,
  onOpenSync,
  onSelectSkin,
  onSaved,
  onLockStateChanged,
  onToast,
}) => {
  const [draft, setDraft] = useState<AppSettings>(settings)
  const [relayStatus, setRelayStatus] = useState<SyncRelayStatus | null>(null)
  const [saving, setSaving] = useState(false)
  const [vaultBusy, setVaultBusy] = useState(false)

  const mountedRef = useRef(true)
  const savingRef = useRef(false)
  const vaultBusyRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (!open) {
      setRelayStatus(null)
      return
    }
    setDraft(settings)
    let cancelled = false
    void api
      .getSyncOverview()
      .then((ov) => {
        if (!cancelled && mountedRef.current && ov?.relay) setRelayStatus(ov.relay)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [open, settings, settingsReloadSeq])

  const handleVaultBusyChange = useCallback((busy: boolean) => {
    vaultBusyRef.current = busy
    if (mountedRef.current) setVaultBusy(busy)
  }, [])

  const modalBusy = saving || vaultBusy
  const handleClose = () => {
    if (savingRef.current || vaultBusyRef.current) return
    onClose()
  }

  const patch = (p: Partial<AppSettings>) => setDraft((prev) => ({ ...prev, ...p }))

  const activeSkinId = normalizeSkinId(draft.theme)

  const handlePickSkin = (skinId: SkinId) => {
    applyDomSkin(skinId)
    patch({ theme: skinId })
    if (onSelectSkin) {
      onSelectSkin(skinId)
    } else {
      const nextPayload: AppSettings = { ...settings, theme: skinId }
      void api
        .saveSettings(nextPayload)
        .then((saved) => {
          if (mountedRef.current) onSaved(saved)
        })
        .catch(() => {})
    }
  }

  const handleSave = async () => {
    if (savingRef.current || vaultBusyRef.current) return
    const fallbackKeepAlive =
      Number.isInteger(settings.defaultKeepAliveSeconds) &&
      settings.defaultKeepAliveSeconds >= 5 &&
      settings.defaultKeepAliveSeconds <= 300
        ? settings.defaultKeepAliveSeconds
        : 30
    const sanitizedKeepAlive =
      Number.isInteger(draft.defaultKeepAliveSeconds) &&
      draft.defaultKeepAliveSeconds >= 5 &&
      draft.defaultKeepAliveSeconds <= 300
        ? draft.defaultKeepAliveSeconds
        : fallbackKeepAlive
    const sanitizedFontSize = Number.isFinite(draft.terminalFontSize)
      ? Math.max(11, Math.min(22, Math.round(draft.terminalFontSize)))
      : 14
    const sanitizedProxyPort =
      Number.isInteger(draft.appProxyPort) &&
      (draft.appProxyPort || 0) >= 1 &&
      (draft.appProxyPort || 0) <= 65535
        ? draft.appProxyPort!
        : draft.appProxyEnabled
        ? 7890
        : 0
    const payload: AppSettings = {
      ...draft,
      theme: normalizeSkinId(draft.theme),
      defaultKeepAliveSeconds: sanitizedKeepAlive,
      terminalFontSize: sanitizedFontSize,
      appProxyType: draft.appProxyType === 'socks5' ? 'socks5' : 'http',
      appProxyHost: (draft.appProxyHost || '').trim(),
      appProxyPort: sanitizedProxyPort,
      appProxyUsername: (draft.appProxyUsername || '').trim(),
    }
    savingRef.current = true
    setSaving(true)
    try {
      const saved = await api.saveSettings(payload)
      if (!mountedRef.current) return
      applyDomSkin(saved.theme)
      onSaved(saved)
      savingRef.current = false
      setSaving(false)
      onClose()
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      savingRef.current = false
      if (mountedRef.current) setSaving(false)
    }
  }

  const relaySummary = formatRelaySummary(relayStatus)

  return (
    <ModalShell open={open} onClose={handleClose}>
      <div className="w-full max-w-xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[88vh]">
        <div className="px-5 py-4 border-b border-ag-border flex items-center justify-between bg-ag-sidebar">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-300">
              <Settings className="w-4 h-4" />
            </div>
            <h2 className="text-sm font-semibold text-ag-text">设置 · GravitySSH v{appVersion}</h2>
          </div>
          <button
            type="button"
            disabled={modalBusy}
            onClick={handleClose}
            aria-label="关闭设置窗口"
            className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 disabled:cursor-not-allowed"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          <section className="space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-indigo-300 uppercase tracking-wider">
              <Palette className="w-3.5 h-3.5" />
              外观皮肤
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {BUILTIN_SKINS.map((skin) => {
                const selected = activeSkinId === skin.id
                return (
                  <button
                    key={skin.id}
                    type="button"
                    disabled={modalBusy}
                    aria-pressed={selected}
                    onClick={() => handlePickSkin(skin.id)}
                    className={`group relative rounded-xl p-2.5 border text-left transition flex flex-col gap-2 disabled:opacity-40 ${
                      selected
                        ? 'bg-indigo-500/15 border-indigo-400/60 shadow-sm'
                        : 'bg-ag-input border-ag-border hover:border-ag-borderStrong hover:bg-ag-elevated'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-1.5">
                      <div className="flex items-center gap-1">
                        {skin.swatches.map((hex, i) => (
                          <span
                            key={`${skin.id}-${i}`}
                            className="w-3.5 h-3.5 rounded-full border border-black/15 shadow-inner shrink-0"
                            style={{ backgroundColor: hex }}
                          />
                        ))}
                      </div>
                      {selected && <Check className="w-3.5 h-3.5 text-indigo-300 shrink-0" />}
                    </div>
                    <span className="text-xs font-medium text-ag-text truncate">{skin.label}</span>
                  </button>
                )
              })}
            </div>
          </section>

          <div className="rounded-xl bg-ag-input border border-cyan-500/25 p-3.5 flex items-center justify-between gap-3">
            <div>
              <div className="text-xs font-semibold text-ag-text">多端同步</div>
              <p className="text-[11px] text-ag-muted mt-0.5">
                当前中继：{relaySummary}
              </p>
            </div>
            <button
              type="button"
              disabled={modalBusy}
              onClick={() => {
                if (!modalBusy) {
                  onClose()
                  onOpenSync()
                }
              }}
              className="shrink-0 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/35 text-xs font-medium flex items-center gap-1.5 transition disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              打开同步
            </button>
          </div>
          <AppProxySection draft={draft} patch={patch} />
          <SettingsToggles draft={draft} patch={patch} />
          <UpdateCheckSection
            appVersion={appVersion}
            updateInfo={updateInfo}
            checkOnStartup={draft.checkUpdatesOnStartup}
            onToggleCheckOnStartup={(v) => patch({ checkUpdatesOnStartup: v })}
            onUpdateFound={onUpdateFound}
            onToast={onToast}
          />
          <SshCacheSection onToast={onToast} />
          <SnapshotsSection onRestored={onLockStateChanged} onToast={onToast} />
          <DiagnosticsSection onToast={onToast} />
          <VaultPasswordSection
            securityInfo={securityInfo}
            lockState={lockState}
            activeSessionCount={activeSessionCount}
            onLockStateChanged={onLockStateChanged}
            onLocked={() => {
              onClose()
              onLockStateChanged()
            }}
            onBusyChange={handleVaultBusyChange}
            onToast={onToast}
          />
        </div>

        <div className="px-5 py-3.5 border-t border-ag-border flex justify-end gap-2 bg-ag-sidebar">
          <button type="button" disabled={modalBusy} onClick={handleClose} className="ag-btn-ghost">
            取消
          </button>
          <button type="button" onClick={() => void handleSave()} disabled={modalBusy} className="ag-btn-primary">
            {saving ? '保存中...' : '保存设置'}
          </button>
        </div>
      </div>
    </ModalShell>
  )
}
