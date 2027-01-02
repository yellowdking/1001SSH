import React, { useCallback, useEffect, useRef } from 'react'
import type { AppSettings, ServerView, SessionInfo } from '../../types'
import type { SftpDock } from '../../shared/hooks/useLayoutState'
import type { OpsTab } from '../ops/useOpsSlice'
import type { TerminalActions } from './terminalStream'
import { api } from '../../wailsApi'
import { TerminalPane } from './TerminalPane'
import { SftpPanel } from '../sftp/SftpPanel'
import { ResizeHandle } from '../../shared/ResizeHandle'

interface SessionWorkspaceProps {
  session: SessionInfo
  servers: ServerView[]
  sessions: SessionInfo[]
  visible: boolean
  settings: AppSettings
  showSftp: boolean
  sftpDock?: SftpDock
  sftpWidth: number
  sftpHeight?: number
  onSftpWidthChange: (w: number) => void
  onSftpWidthCommit: (w: number) => void
  onSftpHeightChange?: (h: number) => void
  onSftpHeightCommit?: (h: number) => void
  onToggleSftpDock?: () => void
  rightDrawer: 'none' | 'history' | 'shortcuts'
  broadcastCount?: number
  runningTunnelCount?: number
  onToggleSftp: (sessionId: string) => void
  onToggleRightDrawer: (mode: 'history' | 'shortcuts') => void
  onToggleAutocomplete: () => void
  onReconnect: (serverId: string, replaceSessionId?: string) => void
  onOpenTunnels: (serverId: string) => void
  onOpenOps: (sessionId: string, initialTab?: OpsTab) => void
  getBroadcastSessionIds?: () => string[]
  onRegisterTerminal?: (sessionId: string, actions: TerminalActions | null) => void
  onToast: (msg: string, type?: 'info' | 'warning' | 'error') => void
}

export const SessionWorkspace: React.FC<SessionWorkspaceProps> = React.memo(({
  session, servers, sessions, visible, settings, showSftp, sftpDock = 'bottom', sftpWidth, sftpHeight = 228,
  onSftpWidthChange, onSftpWidthCommit, onSftpHeightChange, onSftpHeightCommit, onToggleSftpDock,
  rightDrawer, broadcastCount = 0, runningTunnelCount = 0,
  onToggleSftp, onToggleRightDrawer, onToggleAutocomplete, onReconnect, onOpenTunnels, onOpenOps, getBroadcastSessionIds, onRegisterTerminal, onToast,
}) => {
  const rootRef = useRef<HTMLDivElement | null>(null)
  const localTerminalRef = useRef<TerminalActions | null>(null)

  useEffect(() => {
    const el = rootRef.current as (HTMLDivElement & { inert?: boolean }) | null
    if (!el) return
    el.inert = !visible
    if (!visible) {
      el.setAttribute('inert', '')
      if (document.activeElement && el.contains(document.activeElement)) {
        ;(document.activeElement as HTMLElement).blur?.()
      }
    } else {
      el.removeAttribute('inert')
    }
  }, [visible])

  const handleRegisterTerminal = useCallback(
    (sessionId: string, actions: TerminalActions | null) => {
      localTerminalRef.current = actions
      onRegisterTerminal?.(sessionId, actions)
    },
    [onRegisterTerminal]
  )

  const handleToggleSftp = useCallback(() => onToggleSftp(session.sessionId), [onToggleSftp, session.sessionId])
  const handleOpenOps = useCallback(() => onOpenOps(session.sessionId, 'health'), [onOpenOps, session.sessionId])
  const handleOpenHealthOps = useCallback(() => onOpenOps(session.sessionId, 'health'), [onOpenOps, session.sessionId])
  const handleOpenDockerOps = useCallback(() => onOpenOps(session.sessionId, 'containers'), [onOpenOps, session.sessionId])
  const handleOpenSetip = useCallback(() => onOpenOps(session.sessionId, 'setip'), [onOpenOps, session.sessionId])
  const handleCdInTerminal = useCallback(
    (d: string) => {
      localTerminalRef.current?.resetInputLine()
      void api.writeTerminal(session.sessionId, `cd '${d.replace(/'/g, "'\\''")}'\r`).catch(() => {})
    },
    [session.sessionId]
  )

  const server = servers.find((srv) => srv.id === session.serverId)

  useEffect(() => {
    if (!visible || showSftp || !session.sftpReady) return
    return api.onFileDrop(async (paths) => {
      if (document.querySelector('[role="dialog"]')) return
      let dest = session.homeDir || '/'
      try {
        const liveCwd = await api.getSessionCwd(session.sessionId)
        if (liveCwd && liveCwd.trim()) dest = liveCwd.trim()
      } catch {
        /**/
      }
      try {
        const count = await api.sftpUploadFiles(session.sessionId, paths, dest)
        if (count > 0) onToast(`已上传 ${count} 个文件到 ${dest}`)
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        onToast(msg.includes('传输已取消') ? '已取消传输' : `上传失败: ${msg}`, msg.includes('传输已取消') ? 'info' : 'error')
      }
    })
  }, [visible, showSftp, session.sftpReady, session.sessionId, session.homeDir, onToast])

  const isBottomSftp = showSftp && sftpDock === 'bottom'

  return (
    <div
      ref={rootRef}
      aria-hidden={!visible}
      className={`absolute inset-0 flex min-w-0 min-h-0 ${isBottomSftp ? 'flex-col' : 'flex-row'} ${visible ? 'z-10 opacity-100 visible' : 'z-0 opacity-0 invisible pointer-events-none'}`}
    >
      <TerminalPane
        session={session}
        tmuxAutoAttach={Boolean(server?.tmuxAutoAttach)}
        active={visible}
        settings={settings}
        showSftp={showSftp}
        rightDrawer={rightDrawer}
        broadcastCount={broadcastCount}
        runningTunnelCount={runningTunnelCount}
        onToggleSftp={handleToggleSftp}
        onToggleRightDrawer={onToggleRightDrawer}
        onToggleAutocomplete={onToggleAutocomplete}
        onReconnect={onReconnect}
        onOpenTunnels={onOpenTunnels}
        onOpenOps={handleOpenOps}
        onOpenHealthOps={handleOpenHealthOps}
        onOpenDockerOps={handleOpenDockerOps}
        onOpenSetip={handleOpenSetip}
        onToast={onToast}
        getBroadcastSessionIds={getBroadcastSessionIds}
        onRegisterTerminal={handleRegisterTerminal}
      />
      {showSftp && (
        isBottomSftp ? (
          <>
            <ResizeHandle
              width={sftpHeight}
              min={140}
              max={480}
              direction="top"
              onChange={onSftpHeightChange}
              onCommit={onSftpHeightCommit}
              title="拖动调整 SFTP 面板高度"
            />
            <SftpPanel
              session={session}
              servers={servers}
              sessions={sessions}
              active={visible}
              dock="bottom"
              width={sftpWidth}
              height={sftpHeight}
              followTerminal={settings.sftpFollowTerminal}
              onCdInTerminal={handleCdInTerminal}
              onToggleDock={onToggleSftpDock}
              onClose={handleToggleSftp}
              onToast={onToast}
            />
          </>
        ) : (
          <>
            <ResizeHandle
              width={sftpWidth}
              min={220}
              max={540}
              direction="left"
              onChange={onSftpWidthChange}
              onCommit={onSftpWidthCommit}
              title="拖动调整 SFTP 面板宽度"
            />
            <SftpPanel
              session={session}
              servers={servers}
              sessions={sessions}
              active={visible}
              dock="right"
              width={sftpWidth}
              height={sftpHeight}
              followTerminal={settings.sftpFollowTerminal}
              onCdInTerminal={handleCdInTerminal}
              onToggleDock={onToggleSftpDock}
              onClose={handleToggleSftp}
              onToast={onToast}
            />
          </>
        )
      )}
    </div>
  )
})
