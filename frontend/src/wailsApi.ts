import type {
  AppSettings, BatchExecRequest, BatchExecResult, BuiltinTemplate, CommandRecord, CommandShortcut,
  CompletionItem, ComposeUpdatePrompt, DiagnosticSummary, DockerAction, DockerUpdateSummary, HealthOptimizeResult, HealthUpdatePreview, HostMetrics, KeyDeployResult,
  OpsSection, OpsSnapshot, PresetLoadResult, ProxyConfig, ProxyDownloadRequest, ProxyDownloadResult,
  ProxyTestResult, RemoteProxyStatus, ServerHealthReport, ServerLatencyResult,
  ServerSaveRequest, ServerView, SessionInfo, SetipComboPreset, SetipInspectResult,
  SetipListCacheStatus, SetipServerConfig,
  SSHCacheClearResult, SSHCacheInfo, SSHKeyMeta,
  TunnelRule, TunnelView, UpdateCheckResult, VaultLockState, VaultSecurityInfo, VaultSnapshotInfo,
  WebDAVRestoreResult, WebDAVSyncSaveRequest, WebDAVSyncView, WebDAVTestResult,
} from './types'
import { callGo, sftpApi } from './wailsSftpApi'
import { syncApi } from './wailsSyncApi'

declare global {
  interface Window {
    go?: { main?: { App?: Record<string, (...args: unknown[]) => Promise<unknown>> } }
    runtime?: {
      EventsOn: (eventName: string, callback: (...data: unknown[]) => void) => () => void
      OnFileDrop?: (callback: (x: number, y: number, paths: string[]) => void, useDropTarget: boolean) => void
      OnFileDropOff?: () => void
      ClipboardSetText?: (text: string) => Promise<boolean | void>
      ClipboardGetText?: () => Promise<string>
    }
  }
}

const fileDropSubscribers = new Set<(paths: string[], x?: number, y?: number) => void>()
let boundFileDropRuntime: Window['runtime'] | null = null

export const api = {
  ...sftpApi,
  ...syncApi,
  getAppVersion: () => callGo<string>('GetAppVersion'),
  checkForUpdates: () => callGo<UpdateCheckResult>('CheckForUpdates'),
  openExternalURL: (url: string) => callGo<void>('OpenExternalURL', url),
  getVaultSecurityInfo: () => callGo<VaultSecurityInfo>('GetVaultSecurityInfo'),
  getVaultLockState: () => callGo<VaultLockState>('GetVaultLockState'),
  lockVault: () => callGo<void>('LockVault'),
  lockApp: () => callGo<void>('LockApp'),
  unlockVault: (password: string) => callGo<void>('UnlockVault', password),
  setVaultPassword: (cur: string, next: string) => callGo<void>('SetVaultPassword', cur, next),
  touchUserActivity: () => callGo<void>('TouchUserActivity'),
  minimizeToTray: () => callGo<void>('MinimizeToTray'),
  listServers: () => callGo<ServerView[]>('ListServers'),
  saveServer: (req: ServerSaveRequest) => callGo<ServerView>('SaveServer', req),
  deleteServer: (id: string) => callGo<void>('DeleteServer', id),
  testServerConnection: (req: ServerSaveRequest) => callGo<string>('TestServerConnection', req),
  probeServersLatency: (serverIds: string[] = []) =>
    callGo<ServerLatencyResult[]>('ProbeServersLatency', serverIds),
  listSSHKeys: () => callGo<SSHKeyMeta[]>('ListSSHKeys'),
  importSSHKeyFromText: (name: string, pem: string, pass: string, comment: string) =>
    callGo<SSHKeyMeta>('ImportSSHKeyFromText', name, pem, pass, comment),
  importSSHKeyFromFile: (name: string, pass: string, comment: string) =>
    callGo<SSHKeyMeta | null>('ImportSSHKeyFromFile', name, pass, comment),
  pickAndReadSSHKeyFile: () => callGo<{ cancelled: string; fileName?: string; content?: string }>('PickAndReadSSHKeyFile'),
  generateSSHKey: (name: string, algo: string, pass: string, comment: string) =>
    callGo<SSHKeyMeta>('GenerateSSHKey', name, algo, pass, comment),
  renameSSHKey: (id: string, name: string) => callGo<SSHKeyMeta>('RenameSSHKey', id, name),
  deleteSSHKey: (id: string) => callGo<void>('DeleteSSHKey', id),
  deploySSHKeyToServers: (keyId: string, serverIds: string[], newPort: number, clearOldKeys = false) =>
    callGo<KeyDeployResult[]>('DeploySSHKeyToServers', keyId, serverIds, newPort, clearOldKeys),
  unlockSSHKeyToPassword: (keyId: string, serverIds: string[], password: string) =>
    callGo<KeyDeployResult[]>('UnlockSSHKeyToPassword', keyId, serverIds, password),
  connectServer: (serverId: string, cols: number, rows: number) =>
    callGo<SessionInfo>('ConnectServer', serverId, cols, rows),
  disconnectSession: (sessionId: string) => callGo<void>('DisconnectSession', sessionId),
  writeTerminal: (sessionId: string, data: string) => callGo<void>('WriteTerminal', sessionId, data),
  resizeTerminal: (sessionId: string, cols: number, rows: number) => callGo<void>('ResizeTerminal', sessionId, cols, rows),
  setSessionCwd: (sessionId: string, remotePath: string) => callGo<void>('SetSessionCWD', sessionId, remotePath),
  getSessionCwd: (sessionId: string) => {
    const fn = window.go?.main?.App?.GetSessionCWD
    return fn ? (fn(sessionId) as Promise<string>) : Promise.resolve('')
  },
  getSessionMetrics: (sessionId: string) => callGo<HostMetrics>('GetSessionMetrics', sessionId),
  switchTerminalIme: () => callGo<void>('SwitchTerminalIME'),
  listCommandHistory: (serverId: string, limit: number) => callGo<CommandRecord[]>('ListCommandHistory', serverId, limit),
  deleteHistoryEntry: (id: string) => callGo<void>('DeleteHistoryEntry', id),
  clearHistory: (serverId: string) => callGo<void>('ClearHistory', serverId),
  listShortcuts: () => callGo<CommandShortcut[]>('ListShortcuts'),
  listOpsTemplates: () => callGo<BuiltinTemplate[]>('ListOpsTemplates'),
  saveOpsTemplate: (tpl: Partial<BuiltinTemplate>) => callGo<BuiltinTemplate>('SaveOpsTemplate', tpl),
  deleteOpsTemplate: (id: string) => callGo<void>('DeleteOpsTemplate', id),
  loadPresetTemplates: () => callGo<PresetLoadResult>('LoadPresetTemplates'),
  saveShortcut: (sc: Partial<CommandShortcut>) => callGo<CommandShortcut>('SaveShortcut', sc),
  deleteShortcut: (id: string) => callGo<void>('DeleteShortcut', id),
  runShortcut: (sessionId: string, shortcutId: string, execute: boolean) =>
    callGo<void>('RunShortcut', sessionId, shortcutId, execute),
  suggestCommandsForSession: (input: string, serverId: string, sessionId: string) =>
    callGo<CompletionItem[]>('SuggestCommandsForSession', input, serverId, sessionId),
  getDiagnostics: (limit: number) => callGo<DiagnosticSummary>('GetDiagnostics', limit),
  exportDiagnostics: (limit: number) => callGo<string>('ExportDiagnostics', limit),
  clearDiagnostics: () => callGo<void>('ClearDiagnostics'),
  getSettings: () => callGo<AppSettings>('GetSettings'),
  saveSettings: (settings: AppSettings) => callGo<AppSettings>('SaveSettings', settings),
  getSshCacheInfo: () => callGo<SSHCacheInfo>('GetSSHCacheInfo'),
  clearSshHostCache: (host: string, port: number) => callGo<SSHCacheClearResult>('ClearSSHHostCache', host, port),
  clearAllSshCache: () => callGo<SSHCacheClearResult>('ClearAllSSHCache'),
  listTunnels: (serverId = '') => callGo<TunnelView[]>('ListTunnels', serverId),
  saveTunnel: (rule: TunnelRule) => callGo<TunnelView>('SaveTunnel', rule),
  deleteTunnel: (id: string) => callGo<void>('DeleteTunnel', id),
  startTunnel: (id: string) => callGo<TunnelView>('StartTunnel', id),
  stopTunnel: (id: string) => callGo<void>('StopTunnel', id),
  opsInspect: (sessionId: string, section: OpsSection = 'all') =>
    callGo<OpsSnapshot>('OpsInspect', sessionId, section),
  opsKillProcess: (sessionId: string, pid: number, force = false) =>
    callGo<void>('OpsKillProcess', sessionId, pid, force),
  opsDockerAction: (sessionId: string, containerId: string, action: DockerAction) =>
    callGo<void>('OpsDockerAction', sessionId, containerId, action),
  opsDockerLogs: (sessionId: string, containerId: string, tail = 120) =>
    callGo<string>('OpsDockerLogs', sessionId, containerId, tail),
  opsHealthCheck: (sessionId: string, deep = true, refreshIndex = false) =>
    callGo<ServerHealthReport>('OpsHealthCheck', sessionId, deep, refreshIndex),
  opsHealthPreviewUpdates: (sessionId: string, securityOnly = false) =>
    callGo<HealthUpdatePreview>('OpsHealthPreviewUpdates', sessionId, securityOnly),
  opsHealthInspectIssueLogs: (sessionId: string, itemId: string, detail = '') =>
    callGo<string>('OpsHealthInspectIssueLogs', sessionId, itemId, detail),
  opsHealthOptimize: (sessionId: string, actionIds: string[]) =>
    callGo<HealthOptimizeResult>('OpsHealthOptimize', sessionId, actionIds),
  batchExecServers: (req: BatchExecRequest) =>
    callGo<BatchExecResult[]>('BatchExecServers', req),
  broadcastTerminalInput: (sessionIds: string[], data: string) =>
    callGo<number>('BroadcastTerminalInput', sessionIds, data),
  listVaultSnapshots: () => callGo<VaultSnapshotInfo[]>('ListVaultSnapshots'),
  createVaultSnapshot: (reason = '') => callGo<VaultSnapshotInfo>('CreateVaultSnapshot', reason),
  restoreVaultSnapshot: (id: string) => callGo<VaultSnapshotInfo>('RestoreVaultSnapshot', id),
  deleteVaultSnapshot: (id: string) => callGo<void>('DeleteVaultSnapshot', id),
  getWebdavConfig: () => callGo<WebDAVSyncView>('GetWebDAVConfig'),
  saveWebdavConfig: (req: WebDAVSyncSaveRequest) => callGo<WebDAVSyncView>('SaveWebDAVConfig', req),
  testWebdavConnection: (req: WebDAVSyncSaveRequest) => callGo<WebDAVTestResult>('TestWebDAVConnection', req),
  syncWebdavNow: (req: WebDAVSyncSaveRequest, forceOverwriteEmpty = false) =>
    callGo<WebDAVSyncView>('SyncWebDAVNow', req, forceOverwriteEmpty),
  restoreWebdavSync: (req: WebDAVSyncSaveRequest) => callGo<WebDAVRestoreResult>('RestoreWebDAVSync', req),
  clearWebdavConfig: () => callGo<WebDAVSyncView>('ClearWebDAVConfig'),
  testAppProxy: (cfg: ProxyConfig) => callGo<ProxyTestResult>('TestAppProxy', cfg),
  setipGetCacheStatus: () => callGo<SetipListCacheStatus>('SetipGetCacheStatus'),
  setipRefreshLists: () => callGo<SetipListCacheStatus>('SetipRefreshLists'),
  setipSaveCombo: (combo: Partial<SetipComboPreset>) =>
    callGo<SetipComboPreset>('SetipSaveCombo', combo),
  setipDeleteCombo: (id: string) => callGo<void>('SetipDeleteCombo', id),
  setipGetServerConfig: (serverId: string) =>
    callGo<SetipServerConfig>('SetipGetServerConfig', serverId),
  setipSaveServerConfig: (cfg: SetipServerConfig) =>
    callGo<SetipServerConfig>('SetipSaveServerConfig', cfg),
  setipInspect: (sessionId: string, serverId: string) =>
    callGo<SetipInspectResult>('SetipInspect', sessionId, serverId),
  setipApply: (sessionId: string, cfg: SetipServerConfig) =>
    callGo<SetipServerConfig>('SetipApply', sessionId, cfg),
  setipPushLists: (sessionId: string, serverId: string) =>
    callGo<SetipServerConfig>('SetipPushLists', sessionId, serverId),
  setipTogglePause: (sessionId: string, pause: boolean) =>
    callGo<void>('SetipTogglePause', sessionId, pause),
  composeCheckDir: (sessionId: string, dir = '') =>
    callGo<ComposeUpdatePrompt>('ComposeCheckDir', sessionId, dir),
  composeRunUpdate: (sessionId: string, dir: string, mode: 'direct' | 'proxy', images: string[] = []) =>
    callGo<void>('ComposeRunUpdate', sessionId, dir, mode, images),
  dockerProxyPullImage: (sessionId: string, image: string) =>
    callGo<void>('DockerProxyPullImage', sessionId, image),
  dockerDirectPullImage: (sessionId: string, image: string) =>
    callGo<void>('DockerDirectPullImage', sessionId, image),
  checkDockerContainersUpdates: (sessionId: string) =>
    callGo<DockerUpdateSummary>('CheckDockerContainersUpdates', sessionId),
  sessionProxyGetStatus: (sessionId: string) =>
    callGo<RemoteProxyStatus>('SessionProxyGetStatus', sessionId),
  sessionProxySetEnabled: (sessionId: string, enabled: boolean, injectEnv = true) =>
    callGo<RemoteProxyStatus>('SessionProxySetEnabled', sessionId, enabled, injectEnv),
  sessionProxySystemUpdate: (sessionId: string, mode: 'upgrade' | 'refresh') =>
    callGo<RemoteProxyStatus>('SessionProxySystemUpdate', sessionId, mode),
  sessionProxyDownload: (req: ProxyDownloadRequest) =>
    callGo<ProxyDownloadResult>('SessionProxyDownload', req),
  onEvent: <T>(eventName: string, handler: (payload: T) => void): (() => void) => {
    if (!window.runtime?.EventsOn) return () => {}
    return window.runtime.EventsOn(eventName, (data: unknown) => handler(data as T))
  },
  onFileDrop: (handler: (paths: string[], x?: number, y?: number) => void): (() => void) => {
    const rt = window.runtime
    if (!rt?.OnFileDrop) return () => {}
    if (boundFileDropRuntime !== rt) {
      fileDropSubscribers.clear()
      boundFileDropRuntime = rt
      rt.OnFileDrop((x, y, paths) => {
        if (!Array.isArray(paths) || paths.length === 0) return
        for (const sub of Array.from(fileDropSubscribers)) {
          sub(paths, x, y)
        }
      }, false)
    }
    fileDropSubscribers.add(handler)
    return () => {
      fileDropSubscribers.delete(handler)
      if (fileDropSubscribers.size === 0 && boundFileDropRuntime === rt) {
        boundFileDropRuntime = null
        rt.OnFileDropOff?.()
      }
    }
  },
}
