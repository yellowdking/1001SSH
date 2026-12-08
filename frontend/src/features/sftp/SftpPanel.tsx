import React, { Suspense, lazy, useCallback, useRef, useState } from 'react'
import { Loader2 } from 'lucide-react'
import type { ServerView, SessionInfo, SFTPFileEntry } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { useSftpState } from './useSftpState'
import { SftpHeader } from './SftpHeader'
import { SftpFileList } from './SftpFileList'
import { SftpTransferBar } from './SftpTransferBar'
import { buildPeerTransferRequest, SftpPeerTransferModal } from './SftpPeerTransferModal'

const SftpEditorModal = lazy(() => import('./SftpEditorModal').then((m) => ({ default: m.SftpEditorModal })))

interface SftpPanelProps {
  session: SessionInfo
  servers?: ServerView[]
  sessions?: SessionInfo[]
  active: boolean
  width: number
  followTerminal: boolean
  onCdInTerminal: (remotePath: string) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const SftpPanel: React.FC<SftpPanelProps> = React.memo(({ session, servers = [], sessions = [], active, width, followTerminal, onCdInTerminal, onToast }) => {
  const sftp = useSftpState(session, active, followTerminal, onToast)
  const currentPathRef = useRef(sftp.currentPath)
  currentPathRef.current = sftp.currentPath
  const [peerEntry, setPeerEntry] = useState<SFTPFileEntry | null>(null)
  const [peerBusy, setPeerBusy] = useState(false)

  const handleCdInTerminal = useCallback(() => {
    onCdInTerminal(currentPathRef.current)
  }, [onCdInTerminal])

  const handleSubmitPeerTransfer = useCallback(
    async (dstServerId: string, dstDir: string) => {
      if (!peerEntry) return
      setPeerBusy(true)
      try {
        const req = buildPeerTransferRequest(
          session.sessionId,
          [peerEntry.path],
          dstServerId,
          dstDir,
          sessions
        )
        const res = await api.sftpTransferToServer(req)
        setPeerEntry(null)
        onToast(`跨机传输完成 (${res.filesTransferred} 项)`)
      } catch (err) {
        const msg = errMsg(err)
        if (msg.includes('传输已取消')) {
          setPeerEntry(null)
          onToast('已取消传输')
        } else {
          onToast(msg, 'error')
        }
      } finally {
        setPeerBusy(false)
      }
    },
    [peerEntry, session.sessionId, sessions, onToast]
  )

  const panelWidth = width > 0 ? `var(--gssh-sftp-width, ${width}px)` : 'var(--gssh-sftp-width, 360px)'

  return (
    <div style={{ width: panelWidth }} className="shrink-0 bg-ag-sidebar border-l border-ag-border flex flex-col h-full min-w-0 select-none">
      <SftpHeader
        sftpReady={session.sftpReady}
        loading={sftp.loading}
        currentPath={sftp.currentPath}
        pathInput={sftp.pathInput}
        showHidden={sftp.showHidden}
        onPathInputChange={sftp.setPathInput}
        onPathInputFocusChange={sftp.onPathInputFocusChange}
        onSubmitPath={sftp.handleSubmitPath}
        onGoHome={sftp.handleGoHome}
        onGoUp={sftp.handleGoUp}
        onUpload={sftp.handleUpload}
        onMkdir={sftp.handleMkdir}
        onToggleHidden={sftp.handleToggleHidden}
        onRefresh={sftp.handleRefresh}
        onCdInTerminal={handleCdInTerminal}
      />

      <div className="flex-1 overflow-y-auto">
        {!session.sftpReady ? (
          <div className="h-full flex flex-col items-center justify-center p-6 text-center text-ag-muted text-xs gap-2">
            {session.status === 'connecting' ? (
              <><Loader2 className="w-5 h-5 animate-spin text-indigo-400" /><span>正在连接...</span></>
            ) : (
              <span>未连接</span>
            )}
          </div>
        ) : sftp.error ? (
          <div className="p-4 text-xs text-rose-300 bg-rose-500/10 m-2 rounded-xl border border-rose-500/25">{sftp.error}</div>
        ) : sftp.visibleEntries.length === 0 ? (
          <div className="py-12 text-center text-xs text-ag-subtle">当前目录为空</div>
        ) : (
          <SftpFileList
            entries={sftp.visibleEntries}
            busyPaths={sftp.busyPaths}
            onOpenDir={sftp.handleOpenDir}
            onEditFile={sftp.handleEditFile}
            onDownload={sftp.handleDownload}
            onDownloadFolder={sftp.handleDownloadFolder}
            onCompress={sftp.handleCompress}
            onExtract={sftp.handleExtract}
            onAlignPerms={sftp.handleAlignPerms}
            onRename={sftp.handleRename}
            onDelete={sftp.handleDelete}
            onPeerTransfer={setPeerEntry}
          />
        )}
      </div>

      <SftpTransferBar
        sessionId={session.sessionId}
        sessionStatus={session.status}
        onUploadDone={sftp.handleUploadProgressDone}
      />

      <div className="px-3 py-1.5 border-t border-ag-border/70 bg-ag-sidebar text-[10px] text-ag-subtle flex items-center justify-between gap-2">
        <span className="truncate">共 {sftp.visibleEntries.length} 项</span>
      </div>

      {sftp.editingFile && (
        <Suspense fallback={null}>
          <SftpEditorModal
            open
            editorToken={sftp.editingFile.token}
            remotePath={sftp.editingFile.path}
            initialContent={sftp.editingFile.content}
            saving={sftp.savingFile}
            onSave={sftp.handleSaveFile}
            onClose={sftp.handleCloseEditor}
          />
        </Suspense>
      )}
      {sftp.dialogNode}
      <SftpPeerTransferModal
        open={peerEntry !== null}
        entry={peerEntry}
        srcSessionId={session.sessionId}
        currentServerId={session.serverId}
        servers={servers}
        sessions={sessions}
        transferring={peerBusy}
        onClose={() => setPeerEntry(null)}
        onCancelTransfer={() => {
          void api.sftpCancelTransfer(session.sessionId).catch(() => {})
        }}
        onSubmit={handleSubmitPeerTransfer}
      />
    </div>
  )
})
