import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ServerView } from './types'
import type { OpsTab } from './features/ops/useOpsSlice'
import { useAppData } from './shared/hooks/useAppData'
import { useLayoutState } from './shared/hooks/useLayoutState'
import { useActionDialogs } from './shared/hooks/useActionDialogs'
import { useSettingsShortcut, useWorkspaceLayout } from './shared/hooks/useWorkspaceLayout'
import { useTerminalController } from './features/terminal/useTerminalController'
import { useSyncSlice } from './features/sync/useSyncSlice'
import { getBroadcastTargetIds, useBatchSlice } from './features/batch/useBatchSlice'
import { countRunningTunnels } from './features/tunnels/useTunnelsSlice'
import { Sidebar, type SidebarTab } from './features/hosts/Sidebar'
import { HistoryPanel } from './features/tools/HistoryPanel'
import { ShortcutsPanel } from './features/tools/ShortcutsPanel'
import { WelcomeView } from './shared/WelcomeView'
import { SessionTabsBar } from './features/terminal/SessionTabsBar'
import { SessionWorkspace } from './features/terminal/SessionWorkspace'
import { VaultLockScreen } from './features/lock/VaultLockScreen'
import { AppOverlays } from './shared/AppOverlays'
import { ResizeHandle } from './shared/ResizeHandle'
import { api } from './wailsApi'
import { applyDomSkin, getNextSkinId, normalizeSkinId, type SkinId } from './shared/theme/skins'

const KeyVaultView = lazy(() => import('./features/keys/KeyVaultView').then((m) => ({ default: m.KeyVaultView })))

export default function App() {
  const [nav, setNav] = useState<SidebarTab>('servers')
  const [drw, setDrw] = useState<'none' | 'history' | 'shortcuts'>('none')
  const [srvM, setSrvM] = useState(false)
  const [editS, setEditS] = useState<ServerView | null>(null)
  const [cfgM, setCfgM] = useState(false)
  const [tunM, setTunM] = useState(false)
  const [tunSrvId, setTunSrvId] = useState<string | undefined>(undefined)
  const [opsSid, setOpsSid] = useState<string | null>(null)
  const [opsInitialTab, setOpsInitialTab] = useState<OpsTab>('ports')
  const { syncOpen: syncM, openSync: handleOpenSync, closeSync: handleCloseSync } = useSyncSlice()
  const [toast, setToast] = useState<{ text: string; type: 'info' | 'error' } | null>(null)

  const notify = useCallback((text: string, type: 'info' | 'error' = 'info') => setToast({ text, type }), [])
  useEffect(() => { if (!toast) return; const t = setTimeout(() => setToast(null), 3600); return () => clearTimeout(t) }, [toast])

  const lay = useLayoutState()
  const data = useAppData(notify)
  const { confirm, dialogNode } = useActionDialogs()
  const {
    sessions, activeSessionId: sid, servers, latencies, probingLatency, probingServerIds,
    probeServersLatency, probeSingleServerLatency,
    sshKeys, shortcuts, history, tunnels, settings,
    loadAll, reloadServers, reloadKeys, reloadShortcuts, reloadHistory, reloadTunnels,
    setActiveSessionId, setSessions, setSftpOpenBySession, setShortcuts, setSettings,
    closedSessionIdsRef, lockState,
  } = data
  const locked = Boolean(lockState?.locked)

  const batch = useBatchSlice(sessions, locked, notify)
  const settingsRef = useRef(settings)
  settingsRef.current = settings
  const skinSaveSeqRef = useRef(0)

  const handleSelectSkin = useCallback(
    (skinId: SkinId) => {
      const normalized = applyDomSkin(skinId)
      const seq = ++skinSaveSeqRef.current
      const next: typeof settingsRef.current = { ...settingsRef.current, theme: normalized }
      settingsRef.current = next
      setSettings(next)
      void api
        .saveSettings(next)
        .then((saved) => {
          if (seq !== skinSaveSeqRef.current) return
          const savedSkin = applyDomSkin(saved.theme)
          setSettings({ ...saved, theme: savedSkin })
        })
        .catch(() => {})
    },
    [setSettings]
  )

  const handleCycleSkin = useCallback(() => {
    const nextSkin = getNextSkinId(normalizeSkinId(settingsRef.current.theme))
    handleSelectSkin(nextSkin)
  }, [handleSelectSkin])
  const sessionsRef = useRef(sessions)
  sessionsRef.current = sessions
  const broadcastRef = useRef(batch.broadcastEnabled)
  broadcastRef.current = batch.broadcastEnabled

  const getBroadcastSessionIds = useCallback(
    () => getBroadcastTargetIds(sessionsRef.current, broadcastRef.current),
    []
  )

  const broadcastTargets = useMemo(
    () => getBroadcastTargetIds(sessions, batch.broadcastEnabled),
    [sessions, batch.broadcastEnabled]
  )
  const totalRunningTunnels = useMemo(() => countRunningTunnels(tunnels), [tunnels])

  useEffect(() => {
    if (locked) {
      setCfgM(false)
      setSrvM(false)
      setEditS(null)
      setTunM(false)
      setTunSrvId(undefined)
      setOpsSid(null)
      setToast(null)
      handleCloseSync()
    }
  }, [locked, handleCloseSync])

  useSettingsShortcut(locked, () => setCfgM(true), () => {
    setCfgM(false)
    setSrvM(false)
    setTunM(false)
    setOpsSid(null)
    batch.closeBatch()
    handleCloseSync()
  })
  const { wsRef, drawerRef, previewSftpWidth, commitSftpWidth, previewDrawerWidth, commitDrawerWidth } =
    useWorkspaceLayout(lay, [drw, nav, sessions.length], locked)

  const { act, registerTerminalActions, handleToggleAutocomplete, reconnect: reconn } = useTerminalController({
    nav, setNav, activeSessionId: sid, setActiveSessionId, drawer: drw, sessions, servers, settings, setSettings,
    setSessions, setSftpOpenBySession, setShortcuts, closedSessionIdsRef, reloadServers, confirm, notify,
    estimateInitialPty: lay.estimateInitialPty, wsRef, getBroadcastSessionIds,
  })

  const reload = useCallback(() => { void loadAll() }, [loadAll])
  const handleServersReload = useCallback(async () => {
    await Promise.all([reloadServers(), reloadTunnels()])
  }, [reloadServers, reloadTunnels])
  const handleShortcutsReload = useCallback(() => { void reloadShortcuts() }, [reloadShortcuts])
  const handleHistoryReload = useCallback(() => { void reloadHistory() }, [reloadHistory])
  const handleKeysReload = useCallback(() => {
    void reloadKeys()
    void reloadServers()
  }, [reloadKeys, reloadServers])
  const handleProbeLatency = useCallback(() => { void probeServersLatency() }, [probeServersLatency])
  const handleProbeSingleServer = useCallback((serverId: string) => { void probeSingleServerLatency(serverId) }, [probeSingleServerLatency])
  const toggleSftp = useCallback((id: string) => setSftpOpenBySession((p) => ({ ...p, [id]: !p[id] })), [setSftpOpenBySession])
  const toggleRightDrawer = useCallback((m: 'history' | 'shortcuts') => setDrw((p) => (p === m ? 'none' : m)), [])
  const addSrv = useCallback(() => { setEditS(null); setSrvM(true) }, [])
  const handleEditServer = useCallback((s: ServerView) => { setEditS(s); setSrvM(true) }, [])
  const handleOpenSettings = useCallback(() => setCfgM(true), [])
  const handleCloseSettings = useCallback(() => setCfgM(false), [])
  const handleCloseServerModal = useCallback(() => setSrvM(false), [])
  const handleOpenAllTunnels = useCallback(() => { setTunSrvId(undefined); setTunM(true) }, [])
  const handleOpenServerTunnels = useCallback((serverId: string) => { setTunSrvId(serverId); setTunM(true) }, [])
  const handleCloseTunnels = useCallback(() => setTunM(false), [])
  const handleOpenOps = useCallback((sessionId: string, initialTab: OpsTab = 'ports') => {
    setOpsInitialTab(initialTab)
    setOpsSid(sessionId)
  }, [])
  const handleCloseOps = useCallback(() => setOpsSid(null), [])
  const handleSelectSession = useCallback((id: string) => { setNav('servers'); setActiveSessionId(id) }, [setActiveSessionId])
  const handleCloseSession = useCallback((id: string) => {
    setOpsSid((prev) => (prev === id ? null : prev))
    void act.handleCloseSession(id)
  }, [act])
  const handleOpenKeys = useCallback(() => setNav('keys'), [])
  const handleOpenShortcuts = useCallback(() => setNav('shortcuts'), [])

  if (lockState?.locked) return <VaultLockScreen vaultPath={lockState.vaultPath} onUnlocked={reload} />

  const cur = sessions.find((s) => s.sessionId === sid) || null
  const opsSession = opsSid ? sessions.find((s) => s.sessionId === opsSid) || null : null
  const ov = 'absolute inset-0 z-20 bg-ag-bg ag-app-root'

  return (
    <div className="w-screen h-screen flex overflow-hidden bg-ag-bg text-ag-text ag-app-root">
      <Sidebar
        activeNav={nav}
        collapsed={lay.sidebarCollapsed}
        width={lay.sidebarWidth}
        runningTunnelCount={totalRunningTunnels}
        currentTheme={settings.theme}
        onToggleCollapse={lay.toggleSidebar}
        onWidthCommit={lay.commitSidebarWidth}
        onSelectNav={setNav}
        servers={servers}
        sessions={sessions}
        latencies={latencies}
        probingLatency={probingLatency}
        probingServerIds={probingServerIds}
        keyCount={sshKeys.length}
        shortcutCount={shortcuts.length}
        onAddServer={addSrv}
        onEditServer={handleEditServer}
        onDeleteServer={act.handleDeleteServer}
        onConnectServer={act.handleConnectServer}
        onProbeLatency={handleProbeLatency}
        onProbeSingleServer={handleProbeSingleServer}
        onOpenTunnels={handleOpenAllTunnels}
        onOpenServerTunnels={handleOpenServerTunnels}
        onOpenBatch={() => batch.openBatch()}
        onOpenSync={handleOpenSync}
        onCycleTheme={handleCycleSkin}
        onOpenSettings={handleOpenSettings}
      />
      <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        <SessionTabsBar
          sessions={sessions}
          activeSessionId={sid}
          isServersView={nav === 'servers'}
          broadcastEnabled={batch.broadcastEnabled}
          currentTheme={settings.theme}
          updateInfo={data.updateInfo}
          onSelectSession={handleSelectSession}
          onCloseSession={handleCloseSession}
          onToggleBroadcast={batch.toggleBroadcast}
          onSelectTheme={handleSelectSkin}
        />
        <div ref={wsRef} className="flex-1 min-h-0 flex relative overflow-hidden">
          <div className="flex-1 min-w-0 h-full relative overflow-hidden">
            {sessions.map((s) => {
              const isVisible = nav === 'servers' && sid === s.sessionId
              const isSftpOpen = !!data.sftpOpenBySession[s.sessionId]
              return (
                <SessionWorkspace
                  key={s.sessionId}
                  session={s}
                  servers={servers}
                  sessions={sessions}
                  visible={isVisible}
                  settings={settings}
                  showSftp={isSftpOpen}
                  sftpWidth={isVisible && isSftpOpen ? lay.sftpWidth : 0}
                  onSftpWidthChange={previewSftpWidth}
                  onSftpWidthCommit={commitSftpWidth}
                  rightDrawer={isVisible ? drw : 'none'}
                  broadcastCount={broadcastTargets.length}
                  runningTunnelCount={countRunningTunnels(tunnels, s.serverId)}
                  onToggleSftp={toggleSftp}
                  onToggleRightDrawer={toggleRightDrawer}
                  onToggleAutocomplete={handleToggleAutocomplete}
                  onReconnect={reconn}
                  onOpenTunnels={handleOpenServerTunnels}
                  onOpenOps={handleOpenOps}
                  getBroadcastSessionIds={getBroadcastSessionIds}
                  onRegisterTerminal={registerTerminalActions}
                  onToast={notify}
                />
              )
            })}
            {nav === 'servers' && !sessions.length && (
              <WelcomeView onAddServer={addSrv} onOpenKeys={handleOpenKeys} onOpenShortcuts={handleOpenShortcuts} />
            )}
          </div>
          {nav === 'servers' && sessions.length > 0 && drw !== 'none' && (
            <>
              <ResizeHandle
                width={lay.drawerWidth}
                min={260}
                max={560}
                direction="left"
                onChange={previewDrawerWidth}
                onCommit={commitDrawerWidth}
                title="拖动调整抽屉宽度"
              />
              <div ref={drawerRef} className="shrink-0 h-full min-w-0 flex overflow-hidden [&>*]:!w-full [&>*]:min-w-0">
                {drw === 'shortcuts' && (
                  <ShortcutsPanel compact shortcuts={shortcuts} activeSessionId={cur?.sessionId} onRunShortcut={act.handleRunShortcut} onRunCommand={act.handleRunCommand} onOpenBatch={batch.openBatch} onChanged={handleShortcutsReload} onToast={notify} />
                )}
                {drw === 'history' && (
                  <HistoryPanel compact history={history} activeServerId={cur?.serverId} activeSessionId={cur?.sessionId} onRunCommand={act.handleRunCommand} onShortcutSaved={handleShortcutsReload} onHistoryChanged={handleHistoryReload} onToast={notify} />
                )}
              </div>
            </>
          )}
          {nav === 'keys' && (
            <div className={ov}>
              <Suspense fallback={<div className="h-full flex items-center justify-center text-xs text-ag-muted">正在加载密钥库...</div>}>
                <KeyVaultView keys={sshKeys} servers={servers} onRefresh={handleKeysReload} onToast={notify} />
              </Suspense>
            </div>
          )}
          {nav === 'shortcuts' && <div className={`${ov} flex`}><ShortcutsPanel shortcuts={shortcuts} activeSessionId={cur?.sessionId} onRunShortcut={act.handleRunShortcut} onRunCommand={act.handleRunCommand} onOpenBatch={batch.openBatch} onChanged={handleShortcutsReload} onToast={notify} /></div>}
          {nav === 'history' && <div className={`${ov} flex`}><HistoryPanel history={history} activeServerId={cur?.serverId} activeSessionId={cur?.sessionId} onRunCommand={act.handleRunCommand} onShortcutSaved={handleShortcutsReload} onHistoryChanged={handleHistoryReload} onToast={notify} /></div>}
        </div>
      </div>
      <AppOverlays
        serverModalOpen={srvM}
        editingServer={editS}
        settingsOpen={cfgM}
        syncModalOpen={syncM}
        tunnelModalOpen={tunM}
        tunnelInitialServerId={tunSrvId || ''}
        opsSession={opsSession}
        opsInitialTab={opsInitialTab}
        batchModalOpen={batch.batchOpen}
        batchInitialCommand={batch.initialCommand}
        batchRunning={batch.running}
        batchResults={batch.results}
        toast={toast}
        data={data}
        onCloseServerModal={handleCloseServerModal}
        onCloseSettings={handleCloseSettings}
        onOpenSync={handleOpenSync}
        onCloseSync={handleCloseSync}
        onCloseTunnels={handleCloseTunnels}
        onCloseOps={handleCloseOps}
        onCloseBatch={batch.closeBatch}
        onRunBatch={batch.runBatch}
        onSelectNav={setNav}
        onSelectSkin={handleSelectSkin}
        onServerSaved={() => { void handleServersReload() }}
        onKeyDeployed={handleKeysReload}
        onReload={reload}
        onToast={notify}
      />
      {dialogNode}
    </div>
  )
}
