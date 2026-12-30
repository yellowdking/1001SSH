import React, { useCallback, useEffect, useRef, useState } from 'react'
import { RefreshCw, Settings, X } from 'lucide-react'
import type { SyncRelayStatus } from '../../syncTypes'
import type { AppSettings, UpdateCheckResult, VaultLockState, VaultSecurityInfo } from '../../types'
import { errMsg } from '../../shared/utils/errors'
import { applyDomSkin, normalizeSkinId } from '../../shared/theme/skins'
import { formatRelaySummary } from '../sync/syncUri'
import { api } from '../../wailsApi'
import { ModalShell } from '../../shared/ModalShell'
import { AppProxySection } from './AppProxySection'
import { SettingsToggles } from './SettingsToggles'
import { SshCacheSection } from './SshCacheSection'
import { UpdateCheckSection } from './UpdateCheckSection'
import { WebdavSyncSection, type WebdavSyncSectionHandle } from './WebdavSyncSection'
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
  onSaved,
  onLockStateChanged,
  onToast,
}) => {
  const [draft, setDraft] = useState<AppSettings>(settings)
  const [relayStatus, setRelayStatus] = useState<SyncRelayStatus | null>(null)
  const [saving, setSaving] = useState(false)
  const [vaultBusy, setVaultBusy] = useState(false)
  const [webdavBusy, setWebdavBusy] = useState(false)

  const mountedRef = useRef(true)
  const savingRef = useRef(false)
  const vaultBusyRef = useRef(false)
  const webdavBusyRef = useRef(false)
  const webdavRef = useRef<WebdavSyncSectionHandle | null>(null)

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

  const handleWebdavBusyChange = useCallback((busy: boolean) => {
    webdavBusyRef.current = busy
    if (mountedRef.current) setWebdavBusy(busy)
  }, [])

  const modalBusy = saving || vaultBusy || webdavBusy
  const handleClose = () => {
    if (savingRef.current || vaultBusyRef.current || webdavBusyRef.current) return
    applyDomSkin(settings.theme)
    onClose()
  }

  const patch = (p: Partial<AppSettings>) => setDraft((prev) => ({ ...prev, ...p }))

  const handleAutoLockChange = useCallback(
    async (minutes: number) => {
      const nextDraft: AppSettings = { ...draft, autoLockMinutes: minutes }
      setDraft(nextDraft)
      try {
        const saved = await api.saveSettings(nextDraft)
        if (!mountedRef.current) return
        onSaved(saved)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      }
    },
    [draft, onSaved, onToast]
  )

  const handleSave = async () => {
    if (savingRef.current || vaultBusyRef.current || webdavBusyRef.current) return
    if (webdavRef.current) {
      const ok = await webdavRef.current.saveIfDirty()
      if (!ok || !mountedRef.current) return
    }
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
            <h2 className="text-sm font-semibold text-ag-text">设置 · 1001SSH v{appVersion}</h2>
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
          <WebdavSyncSection
            ref={webdavRef}
            open={open}
            onRestored={onLockStateChanged}
            onBusyChange={handleWebdavBusyChange}
            onToast={onToast}
          />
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
            autoLockMinutes={draft.autoLockMinutes ?? 0}
            onAutoLockChange={handleAutoLockChange}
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
