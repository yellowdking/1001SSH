import React, { Suspense, lazy } from 'react'
import { createPortal } from 'react-dom'
import type { BatchExecResult, ServerView, SessionInfo, UpdateCheckResult } from '../types'
import type { SidebarTab } from '../features/hosts/Sidebar'
import type { OpsTab } from '../features/ops/useOpsSlice'

const ServerModal = lazy(() => import('../features/hosts/ServerModal').then((m) => ({ default: m.ServerModal })))
const SettingsModal = lazy(() => import('../features/settings/SettingsModal').then((m) => ({ default: m.SettingsModal })))
const SyncModal = lazy(() => import('../features/sync/SyncModal').then((m) => ({ default: m.SyncModal })))
const TunnelModal = lazy(() => import('../features/tunnels/TunnelModal').then((m) => ({ default: m.TunnelModal })))
const OpsDrawerModal = lazy(() => import('../features/ops/OpsDrawerModal').then((m) => ({ default: m.OpsDrawerModal })))
const BatchExecModal = lazy(() => import('../features/batch/BatchExecModal').then((m) => ({ default: m.BatchExecModal })))

interface Props {
  serverModalOpen: boolean
  editingServer: ServerView | null
  settingsOpen: boolean
  syncModalOpen: boolean
  tunnelModalOpen: boolean
  tunnelInitialServerId: string
  opsSession: SessionInfo | null
  opsInitialTab?: OpsTab
  batchModalOpen: boolean
  batchInitialCommand?: string
  batchRunning: boolean
  batchResults: BatchExecResult[]
  toast: { text: string; type: 'info' | 'warning' | 'error' } | null
  data: {
    servers: ServerView[]
    sessions: SessionInfo[]
    sshKeys: import('../types').SSHKeyMeta[]
    shortcuts: import('../types').CommandShortcut[]
    tunnels: import('../types').TunnelView[]
    setTunnels: (updater: import('../types').TunnelView[] | ((prev: import('../types').TunnelView[]) => import('../types').TunnelView[])) => void
    settings: import('../types').AppSettings
    settingsReloadSeq?: number
    securityInfo: import('../types').VaultSecurityInfo | null
    lockState: import('../types').VaultLockState | null
    appVersion: string
    updateInfo: UpdateCheckResult | null
    setSettings: (s: import('../types').AppSettings) => void
    setUpdateInfo: (u: UpdateCheckResult | null) => void
  }
  onCloseServerModal: () => void
  onCloseSettings: () => void
  onOpenSync: () => void
  onCloseSync: () => void
  onCloseTunnels: () => void
  onCloseOps: () => void
  onCloseBatch: () => void
  onRunBatch: (serverIds: string[], command: string) => Promise<void>
  onSelectNav: (tab: SidebarTab) => void
  onServerSaved: () => void
  onKeyDeployed: () => void
  onReload: () => void
  onToast: (text: string, type?: 'info' | 'warning' | 'error') => void
}

export const AppOverlays: React.FC<Props> = ({
  serverModalOpen, editingServer, settingsOpen, syncModalOpen,
  tunnelModalOpen, tunnelInitialServerId, opsSession, opsInitialTab = 'ports', batchModalOpen, batchInitialCommand = '', batchRunning, batchResults,
  toast, data,
  onCloseServerModal, onCloseSettings, onOpenSync, onCloseSync,
  onCloseTunnels, onCloseOps, onCloseBatch, onRunBatch,
  onSelectNav, onServerSaved, onKeyDeployed, onReload, onToast,
}) => {
  const activeSessionCount = data.sessions.filter(
    (s) => s.status === 'connected' || s.status === 'connecting'
  ).length

  return (
    <>
      <Suspense fallback={null}>
        {serverModalOpen && (
          <ServerModal
            open
            editingServer={editingServer}
            allServers={data.servers}
            sshKeys={data.sshKeys}
            defaultKeepAliveSeconds={data.settings.defaultKeepAliveSeconds}
            onClose={onCloseServerModal}
            onSaved={() => { onToast(editingServer ? '服务器配置已更新' : '新服务器已保存'); onServerSaved() }}
            onKeyDeployed={onKeyDeployed}
            onGoToKeyVault={() => onSelectNav('keys')}
          />
        )}
        {settingsOpen && (
          <SettingsModal
            open
            settings={data.settings}
            settingsReloadSeq={data.settingsReloadSeq}
            securityInfo={data.securityInfo}
            lockState={data.lockState}
            activeSessionCount={activeSessionCount}
            appVersion={data.appVersion}
            updateInfo={data.updateInfo}
            onUpdateFound={data.setUpdateInfo}
            onClose={onCloseSettings}
            onOpenSync={onOpenSync}
            onSaved={(n) => { data.setSettings(n); onToast('设置已保存') }}
            onLockStateChanged={onReload}
            onToast={onToast}
          />
        )}
        {syncModalOpen && (
          <SyncModal
            open
            onClose={onCloseSync}
            onSynced={onReload}
            onToast={onToast}
          />
        )}
        {tunnelModalOpen && (
          <TunnelModal
            open
            servers={data.servers}
            initialServerId={tunnelInitialServerId}
            tunnels={data.tunnels}
            onTunnelsChange={data.setTunnels}
            onClose={onCloseTunnels}
            onToast={onToast}
          />
        )}
        {opsSession && (
          <OpsDrawerModal
            open
            session={opsSession}
            initialTab={opsInitialTab}
            servers={data.servers}
            sshKeys={data.sshKeys}
            onKeyDeployed={onKeyDeployed}
            onClose={onCloseOps}
            onToast={onToast}
          />
        )}
        {batchModalOpen && (
          <BatchExecModal
            open
            servers={data.servers}
            shortcuts={data.shortcuts}
            initialCommand={batchInitialCommand}
            running={batchRunning}
            results={batchResults}
            onRun={onRunBatch}
            onClose={onCloseBatch}
          />
        )}
      </Suspense>
      {toast && createPortal(
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-5 right-5 z-[100] max-w-lg px-4 py-2.5 rounded-xl text-xs font-medium shadow-ag border backdrop-blur-md flex items-center gap-2 ${
            toast.type === 'error'
              ? 'bg-rose-950/90 border-rose-500/40 text-rose-200'
              : toast.type === 'warning'
                ? 'bg-amber-950/90 border-amber-500/45 text-amber-200'
                : 'bg-ag-elevated/95 border-indigo-500/40 text-ag-text'
          }`}
        >
          <span
            className={`w-2 h-2 rounded-full shrink-0 ${
              toast.type === 'error'
                ? 'bg-rose-400'
                : toast.type === 'warning'
                  ? 'bg-amber-400'
                  : 'bg-emerald-400'
            }`}
          />
          <span>{toast.text}</span>
        </div>,
        document.body
      )}
    </>
  )
}
