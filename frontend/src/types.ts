export type AuthType = 'password' | 'key' | 'both'
export type ProxyType = 'none' | 'socks5' | 'http'
export type JumpMode = 'none' | 'server' | 'custom'

interface ProxyView {
  type: ProxyType
  host: string
  port: number
  username: string
  hasPassword: boolean
}

interface JumpHostView {
  mode: JumpMode
  serverId?: string
  host?: string
  port?: number
  username?: string
  authType?: AuthType
  hasPassword: boolean
  sshKeyId?: string
  useMainProxy?: boolean
}

export interface ServerView {
  id: string
  name: string
  group: string
  color: string
  host: string
  port: number
  username: string
  authType: AuthType
  hasPassword: boolean
  sshKeyId?: string
  proxy: ProxyView
  jumpHost: JumpHostView
  timeoutSeconds: number
  keepAliveSeconds: number
  defaultRemotePath: string
  startupCommand: string
  tmuxAutoAttach?: boolean
  tmuxSessionName?: string
  notes: string
  createdAt: string
  updatedAt: string
  lastConnectedAt?: string
  detectedOs?: string
}

export interface ServerSaveRequest {
  id: string
  name: string
  group: string
  color: string
  host: string
  port: number
  username: string
  authType: AuthType
  password: string
  keepExistingPassword: boolean
  sshKeyId: string
  proxy: {
    type: ProxyType
    host: string
    port: number
    username: string
    password: string
    keepExistingPassword: boolean
  }
  jumpHost: {
    mode: JumpMode
    serverId: string
    host: string
    port: number
    username: string
    authType: AuthType
    password: string
    keepExistingPassword: boolean
    sshKeyId: string
    useMainProxy: boolean
  }
  timeoutSeconds: number
  keepAliveSeconds: number
  defaultRemotePath: string
  startupCommand: string
  tmuxAutoAttach: boolean
  tmuxSessionName: string
  notes: string
}

export interface SSHKeyMeta {
  id: string
  name: string
  keyType: string
  fingerprint: string
  publicKey: string
  hasPassphrase: boolean
  comment?: string
  usageCount: number
  createdAt: string
}

export interface CommandRecord {
  id: string
  command: string
  serverId: string
  serverName: string
  sessionId: string
  executedAt: string
}

export interface CommandShortcut {
  id: string
  name: string
  command: string
  description: string
  category: string
  autoExecute: boolean
  pinned: boolean
  useCount: number
  createdAt: string
  updatedAt: string
}

export interface AppSettings {
  theme: string
  autocompleteEnabled: boolean
  autocompleteFromHistory: boolean
  autoOpenSftp: boolean
  terminalFontFamily: string
  terminalFontSize: number
  scrollbackLines?: number
  autoLockMinutes?: number
  closeToTray?: boolean
  defaultKeepAliveSeconds: number
  maxHistoryEntries: number
  recordCommands: boolean
  monitorBarEnabled: boolean
  autoHealthCheck?: boolean
  sftpFollowTerminal: boolean
  pasteGuardEnabled: boolean
  keywordHighlightEnabled: boolean
  autoSwitchEnglishIme: boolean
  checkUpdatesOnStartup: boolean
  syncRelayUrl?: string
  appProxyEnabled?: boolean
  appProxyType?: ProxyType
  appProxyHost?: string
  appProxyPort?: number
  appProxyUsername?: string
  appProxyPassword?: string
}

export interface VaultSecurityInfo {
  encrypted: boolean
  engine: string
  machineBound: boolean
  userBound: boolean
  vaultPath: string
  keyCount: number
  shortcutCount: number
  serverCount: number
  templateCount?: number
  tunnelCount?: number
}

export interface VaultLockState {
  locked: boolean
  screenLocked?: boolean
  hasPassword: boolean
  vaultPath: string
  schemaVersion: number
}

export interface WebDAVSyncSaveRequest {
  enabled: boolean
  url: string
  keepExistingUrl: boolean
  username: string
  keepExistingUsername: boolean
  password: string
  keepExistingPassword: boolean
  syncPassword: string
  keepExistingSyncPassword: boolean
  insecureSkipVerify: boolean
}

export interface WebDAVSyncView {
  configured: boolean
  enabled: boolean
  hasUrl: boolean
  hasUsername: boolean
  hasPassword: boolean
  hasSyncPassword: boolean
  insecureSkipVerify: boolean
  lastSyncAt?: string
  syncing: boolean
  lastError?: string
}

export interface WebDAVTestResult {
  ok: boolean
  latencyMs: number
  remoteExists: boolean
  message: string
}

export interface WebDAVRestoreResult {
  serverCount: number
  keyCount: number
  shortcutCount: number
  templateCount: number
  tunnelCount: number
  syncedAt: string
}

export interface KeyDeployResult {
  serverId: string
  serverName: string
  ok: boolean
  message: string
}

export interface SFTPFileEntry {
  name: string
  path: string
  isDir: boolean
  isSymlink: boolean
  size: number
  mode: string
  modTime: string
}

export interface SFTPListResult {
  path: string
  parent: string
  entries: SFTPFileEntry[]
}

export interface TransferProgress {
  transferId: string
  sessionId: string
  direction: 'upload' | 'download' | 'peer'
  fileName: string
  remotePath: string
  localPath: string
  transferred: number
  total: number
  percent: number
  status: 'running' | 'done' | 'completed' | 'error'
  error?: string
}

export interface SessionInfo {
  sessionId: string
  serverId: string
  serverName: string
  host: string
  port: number
  username: string
  status: 'connecting' | 'connected' | 'disconnected' | 'error'
  sftpReady: boolean
  homeDir: string
  error?: string
  viaSummary?: string
  createdAt: string
}

export interface HostMetrics {
  sessionId: string
  supported: boolean
  latencyMs: number
  cpuPercent: number
  memUsedMb: number
  memTotalMb: number
  memPercent: number
  diskMount: string
  diskPercent: number
  netRxKbps: number
  netTxKbps: number
  load1: number
  cores: number
  hasGpu: boolean
  gpuUtil: number
  gpuName?: string
  updatedAt: string
}

export interface UpdateCheckResult {
  currentVersion: string
  latestVersion: string
  hasUpdate: boolean
  releaseUrl: string
  downloadUrl: string
  releaseNotes: string
  publishedAt: string
}

export interface RemoteFileContent {
  path: string
  content: string
  size: number
}

export interface BuiltinTemplate {
  id: string
  presetId?: string
  name: string
  category: string
  description: string
  safetyNote: string
  command: string
}

export interface PresetLoadResult {
  added: number
  skipped: number
  templates: BuiltinTemplate[]
}

export interface CompletionItem {
  command: string
  description: string
  category: string
  source: 'dir' | 'file' | 'subcmd' | 'flag' | 'shortcut' | 'history_local' | 'history' | 'builtin' | string
  insertText: string
  score: number
}

export interface SSHCacheInfo {
  knownHostsPath: string
  knownHostCount: number
  dirCacheCount: number
}

export interface SSHCacheClearResult {
  removedKnownHosts: number
  clearedDirCaches: number
  knownHostsPath: string
}

export interface DiagnosticEntry {
  seq: number
  timestamp: string
  level: string
  domain: string
  stage: string
  code: string
  durationMs: number
  source: string
  detail: string
}

export interface DiagnosticSummary {
  totalRecorded: number
  errorCount: number
  entries: DiagnosticEntry[]
}

export type TunnelMode = 'local' | 'remote' | 'dynamic'
export type TunnelStatus = 'stopped' | 'running' | 'error'

export interface TunnelRule {
  id: string
  serverId: string
  name: string
  mode: TunnelMode
  bindHost: string
  listenPort: number
  targetHost: string
  targetPort: number
  autoStart: boolean
  createdAt?: string
  updatedAt?: string
}

export interface TunnelView extends TunnelRule {
  serverName: string
  status: TunnelStatus
  listenAddr: string
  targetAddr: string
  activeConns: number
  bytesTx: number
  bytesRx: number
  lastError?: string
}

export interface ListeningPortItem {
  proto: string
  localAddr: string
  port: number
  pid: number
  process: string
}

export interface ProcessItem {
  pid: number
  user: string
  cpuPercent: number
  memPercent: number
  command: string
}

export interface DockerContainerItem {
  id: string
  name: string
  image: string
  state: string
  status: string
  ports: string
  imageId?: string
  imageCreated?: string
  repoDigests?: string[]
  composeDir?: string
  composeService?: string
  imageStale?: boolean
}

export interface DockerContainerUpdateStatus {
  containerId: string
  containerName: string
  image: string
  composeDir?: string
  composeService?: string
  localImageId?: string
  localCreated?: string
  remoteDigest?: string
  remoteCreated?: string
  hasUpdate: boolean
  localTagNewer?: boolean
  checkError?: string
}

export interface DockerUpdateSummary {
  sessionId: string
  serverId: string
  dockerAvailable: boolean
  totalChecked: number
  updatableCount: number
  checkedAt: string
  items: DockerContainerUpdateStatus[]
}

export interface DockerProxyUpdateResult {
  image: string
  recreatedCount: number
  standaloneSkipped?: string[]
  skippedPull?: boolean
  message: string
  warning?: string
}

export interface OpsSnapshot {
  ports: ListeningPortItem[]
  processes: ProcessItem[]
  containers: DockerContainerItem[]
  dockerAvailable: boolean
  collectedAt: string
}

export type OpsSection = 'all' | 'ports' | 'processes' | 'docker'
export type DockerAction = 'start' | 'stop' | 'restart'

export interface BatchExecRequest {
  serverIds: string[]
  group?: string
  command: string
  timeoutSec?: number
}

export interface BatchExecResult {
  serverId: string
  serverName: string
  host: string
  ok: boolean
  exitCode: number
  durationMs: number
  output: string
  error?: string
}

export interface ServerLatencyResult {
  serverId: string
  reachable: boolean
  latencyMs: number
  checkedAt: string
  error?: string
}

export interface SFTPPeerTransferRequest {
  srcSessionId: string
  srcServerId?: string
  srcPaths: string[]
  dstSessionId?: string
  dstServerId?: string
  dstDir: string
  deleteSource?: boolean
}

export interface SFTPPeerTransferResult {
  filesTransferred: number
  bytesTransferred: number
  dstDir: string
  moved?: boolean
  sourceDeleteWarn?: string
  transferMode?: 'same_host' | 'direct_push' | 'direct_pull' | 'relay' | string
}

export interface SFTPDragOutItem {
  path: string
  name: string
  isDir: boolean
}

export interface SFTPDragOutResult {
  cancelled: boolean
  targetDir?: string
  count: number
  savedPaths?: string[]
}

export interface VaultSnapshotInfo {
  id: string
  createdAt: string
  reason: string
  sizeBytes: number
  serverCount: number
  keyCount: number
  shortcutCount: number
  templateCount?: number
  tunnelCount?: number
}

export interface ProxyConfig {
  type: ProxyType
  host: string
  port: number
  username: string
  password?: string
}

export interface ProxyTestResult {
  ok: boolean
  latencyMs: number
  message: string
}

export type SetipRunMode = 'local' | 'server'

export interface SetipProvinceInfo {
  index: number
  code: string
  name: string
  short: string
}

export interface SetipComboPreset {
  id: string
  name: string
  regions: string[]
  comboKey: string
  updatedAt?: string
}

export interface SetipRuleSpec {
  ports: string
  regions: string
  enabled: boolean
  label?: string
}

export interface SetipPortForwardSpec {
  listenPort: string
  targetHost: string
  targetPort: string
  proto: string
  geoip?: string
  label?: string
  enabled: boolean
}

export interface SetipServerConfig {
  serverId: string
  mode: SetipRunMode
  mirror?: string
  rules: SetipRuleSpec[]
  forwards?: SetipPortForwardSpec[]
  whitelistV4?: string
  whitelistV6?: string
  enableNpm: boolean
  npmGroups?: string[]
  npmCfRealIp: boolean
  lastPushedListAt?: string
  lastPushedScriptVersion?: string
  lastAppliedAt?: string
}

export interface SetipListCacheStatus {
  ready: boolean
  updatedAt?: string
  scriptVersion?: string
  scriptSha256?: string
  fileCount: number
  comboCount: number
  totalBytes: number
  combos: SetipComboPreset[]
  provinces: SetipProvinceInfo[]
}

export interface SetipInspectResult {
  serverId: string
  installed: boolean
  version?: string
  localScriptVersion?: string
  needsScriptUpgrade?: boolean
  legacyDetected?: boolean
  hasResiduals?: boolean
  arch?: string
  unconfirmed?: boolean
  mode: SetipRunMode
  mirror?: string
  paused: boolean
  enableCron: boolean
  rules: SetipRuleSpec[]
  forwards?: SetipPortForwardSpec[]
  whitelistV4?: string
  whitelistV6?: string
  enableNpm: boolean
  npmGroups?: string[]
  npmCfRealIp: boolean
  cacheFileCount: number
  serverListUpdatedAt?: string
  localListUpdatedAt?: string
  needsListPush: boolean
}

export interface SetipSyncPromptEvent {
  sessionId: string
  serverId: string
  serverName: string
  serverListAt?: string
  localListAt?: string
  serverScriptVersion?: string
  localScriptVersion?: string
  needsScriptUpgrade?: boolean
  needsListRefresh: boolean
}

export interface RemoteProxyStatus {
  sessionId: string
  enabled: boolean
  listenPort: number
  httpProxyUrl?: string
  socksProxyUrl?: string
  viaAppProxy: boolean
  transport?: 'ssh-reverse' | 'stdio-bridge' | string
  activeConns: number
  bytesTransferred: number
}

export interface ProxyDownloadRequest {
  sessionId: string
  url: string
  destPath?: string
  executeInTerminal: boolean
  scriptArgs?: string
}

export interface ProxyDownloadResult {
  sessionId: string
  url: string
  savedPath: string
  bytesWritten: number
  executed: boolean
}

export interface ProxyDownloadProgressEvent {
  sessionId: string
  url: string
  destPath?: string
  bytesRead: number
  totalBytes: number
  percent: number
  message: string
  done: boolean
  error?: string
  warning?: string
}

export interface ComposeImageUpdateItem {
  service: string
  image: string
  localDigest?: string
  remoteDigest?: string
  localCreated?: string
  remoteCreated?: string
  hasUpdate: boolean
}

export interface ComposeUpdatePrompt {
  sessionId: string
  serverId: string
  dir: string
  composeFile: string
  images: ComposeImageUpdateItem[]
  checkedAt: string
}

export interface ComposeUpdateProgressEvent {
  sessionId: string
  dir: string
  mode: 'direct' | 'proxy' | string
  stage: string
  percent: number
  message: string
  done: boolean
  error?: string
  warning?: string
}

export type HealthSeverity = 'ok' | 'info' | 'warn' | 'critical'
export type HealthRiskTier = 'L1' | 'L2' | 'L3'

export interface HealthCheckItem {
  id: string
  category: 'system' | 'updates' | 'cleanup' | 'tuning' | 'security' | string
  title: string
  statusText: string
  severity: HealthSeverity
  actionable: boolean
  actionId?: string
  actionLabel?: string
  riskTier?: HealthRiskTier
  defaultChecked?: boolean
  reclaimBytes?: number
  commandPreview?: string
  detail?: string
}

export interface ServerHealthReport {
  sessionId: string
  serverId: string
  supported: boolean
  osName: string
  osFamily: string
  kernel: string
  arch: string
  virt: string
  isContainer: boolean
  isRoot: boolean
  hasSudoNoPass: boolean
  hasSystemd: boolean
  memTotalMb: number
  swapTotalMb: number
  pkgIndexStale: boolean
  pkgIndexAgeDays: number
  securityUpdates: number
  totalUpdates: number
  hasKernelUpdate?: boolean
  kernelUpdatePkg?: string
  hasAuthorizedKeys?: boolean
  rebootRequired: boolean
  issueCount: number
  actionableCount: number
  hasCritical: boolean
  deepScanned: boolean
  checkedAt: string
  durationMs: number
  items: HealthCheckItem[]
}

export interface HealthUpdatePreviewItem {
  name: string
  security: boolean
  kernel?: boolean
  highImpact: boolean
  detail?: string
}

export interface HealthUpdatePreview {
  osFamily: string
  securityOnly: boolean
  totalCount: number
  securityCount: number
  hasKernelUpdate?: boolean
  kernelPackages?: string[]
  highImpactNames?: string[]
  packages: HealthUpdatePreviewItem[]
  commandPreview: string
}

export interface HealthActionProgressEvent {
  sessionId: string
  actionId: string
  title: string
  status: 'running' | 'done' | 'error' | string
  message?: string
  output?: string
  error?: string
  done: boolean
}

export interface HealthActionResult {
  actionId: string
  title: string
  ok: boolean
  durationMs: number
  output?: string
  error?: string
}

export interface HealthOptimizeResult {
  sessionId: string
  results: HealthActionResult[]
  report: ServerHealthReport
}
