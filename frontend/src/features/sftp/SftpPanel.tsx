import React, { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Download, Loader2, Upload, X } from 'lucide-react'
import type { ServerView, SessionInfo, SFTPFileEntry } from '../../types'
import type { SftpDock } from '../../shared/hooks/useLayoutState'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { useSftpState } from './useSftpState'
import { SftpHeader } from './SftpHeader'
import { SftpFileList } from './SftpFileList'
import { SftpTransferBar } from './SftpTransferBar'
import { buildPeerTransferRequest, SftpPeerTransferModal } from './SftpPeerTransferModal'
import { SftpContextMenu } from './SftpContextMenu'
import { useSftpDragTransfer } from './useSftpDragTransfer'
import {
  buildPasteTransferRequest,
  checkPasteSelfConflict,
  clearSftpClipboard,
  clearSftpClipboardIfMatches,
  findPasteNameConflicts,
  isSameSftpServer,
  setSftpClipboard,
  useSftpClipboard,
} from './sftpClipboard'

const SftpEditorModal = lazy(() => import('./SftpEditorModal').then((m) => ({ default: m.SftpEditorModal })))

function transferModeSuffix(mode?: string): string {
  if (mode === 'direct_push') return '（直连）'
  if (mode === 'direct_pull') return '（反向直连）'
  if (mode === 'relay') return '（中转）'
  return ''
}

interface SftpPanelProps {
  session: SessionInfo
  servers?: ServerView[]
  sessions?: SessionInfo[]
  active: boolean
  dock?: SftpDock
  width: number
  height?: number
  followTerminal: boolean
  onCdInTerminal: (remotePath: string) => void
  onToggleDock?: () => void
  onClose?: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const SftpPanel: React.FC<SftpPanelProps> = React.memo(({ session, servers = [], sessions = [], active, dock = 'right', width, height = 228, followTerminal, onCdInTerminal, onToggleDock, onClose, onToast }) => {
  const clearDragRef = useRef<() => void>(() => {})
  const consumeDropTargetRef = useRef<() => string | null>(() => null)
  const sftp = useSftpState(
    session,
    active,
    followTerminal,
    onToast,
    () => clearDragRef.current(),
    () => consumeDropTargetRef.current()
  )
  const clipboard = useSftpClipboard()
  const currentPathRef = useRef(sftp.currentPath)
  currentPathRef.current = sftp.currentPath
  const allEntriesRef = useRef(sftp.allEntries)
  allEntriesRef.current = sftp.allEntries
  const [peerEntry, setPeerEntry] = useState<SFTPFileEntry | null>(null)
  const [peerBusy, setPeerBusy] = useState(false)
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(() => new Set())
  const lastSelectedPathRef = useRef<string | null>(null)
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; entry: SFTPFileEntry | null } | null>(null)
  const [pasting, setPasting] = useState(false)

  const getSelectedForDrag = useCallback(
    (entry: SFTPFileEntry) => {
      if (selectedPaths.has(entry.path)) {
        return sftp.visibleEntries.filter((e) => selectedPaths.has(e.path))
      }
      return [entry]
    },
    [selectedPaths, sftp.visibleEntries]
  )
  const drag = useSftpDragTransfer({
    sessionId: session.sessionId,
    sftpReady: session.sftpReady,
    getSelectedForDrag,
    onToast,
  })
  clearDragRef.current = drag.clearExternalDrag
  consumeDropTargetRef.current = drag.consumeDropTargetDir

  useEffect(() => {
    setSelectedPaths(new Set())
    lastSelectedPathRef.current = null
    setContextMenu(null)
  }, [sftp.currentPath])

  const cutPaths = useMemo(() => {
    if (!clipboard || clipboard.mode !== 'cut' || !isSameSftpServer(clipboard, session)) {
      return undefined
    }
    return new Set(clipboard.items.map((i) => i.path))
  }, [clipboard, session.sessionId, session.serverId])

  const getSelectedEntries = useCallback(
    (fallbackEntry?: SFTPFileEntry | null) => {
      const picked = sftp.visibleEntries.filter((e) => selectedPaths.has(e.path))
      if (picked.length > 0) return picked
      return fallbackEntry ? [fallbackEntry] : []
    },
    [sftp.visibleEntries, selectedPaths]
  )

  const handleSelectEntry = useCallback(
    (entry: SFTPFileEntry, e: React.MouseEvent) => {
      const list = sftp.visibleEntries
      if (e.shiftKey && lastSelectedPathRef.current) {
        const startIdx = list.findIndex((x) => x.path === lastSelectedPathRef.current)
        const endIdx = list.findIndex((x) => x.path === entry.path)
        if (startIdx !== -1 && endIdx !== -1) {
          const [lo, hi] = startIdx <= endIdx ? [startIdx, endIdx] : [endIdx, startIdx]
          const next = new Set(e.ctrlKey || e.metaKey ? selectedPaths : [])
          for (let i = lo; i <= hi; i++) next.add(list[i].path)
          setSelectedPaths(next)
          return
        }
      }
      if (e.ctrlKey || e.metaKey) {
        setSelectedPaths((prev) => {
          const next = new Set(prev)
          if (next.has(entry.path)) next.delete(entry.path)
          else next.add(entry.path)
          return next
        })
        lastSelectedPathRef.current = entry.path
        return
      }
      setSelectedPaths(new Set([entry.path]))
      lastSelectedPathRef.current = entry.path
    },
    [sftp.visibleEntries, selectedPaths]
  )

  const handleContextMenuEntry = useCallback(
    (entry: SFTPFileEntry, e: React.MouseEvent) => {
      if (!selectedPaths.has(entry.path)) {
        setSelectedPaths(new Set([entry.path]))
        lastSelectedPathRef.current = entry.path
      }
      setContextMenu({ x: e.clientX, y: e.clientY, entry })
    },
    [selectedPaths]
  )

  const handleContextMenuEmpty = useCallback(
    (e: React.MouseEvent) => {
      if (!session.sftpReady) return
      e.preventDefault()
      setContextMenu({ x: e.clientX, y: e.clientY, entry: null })
    },
    [session.sftpReady]
  )

  const handleCopyItems = useCallback(
    (items: SFTPFileEntry[]) => {
      if (items.length === 0) return
      setSftpClipboard({
        mode: 'copy',
        srcSessionId: session.sessionId,
        srcServerId: session.serverId,
        srcServerName: session.serverName || session.host,
        items: items.map((i) => ({ name: i.name, path: i.path, isDir: i.isDir })),
      })
      onToast(items.length === 1 ? `已复制 ${items[0].name}` : `已复制 ${items.length} 项`)
    },
    [session.sessionId, session.serverId, session.serverName, session.host, onToast]
  )

  const handleCutItems = useCallback(
    (items: SFTPFileEntry[]) => {
      if (items.length === 0) return
      setSftpClipboard({
        mode: 'cut',
        srcSessionId: session.sessionId,
        srcServerId: session.serverId,
        srcServerName: session.serverName || session.host,
        items: items.map((i) => ({ name: i.name, path: i.path, isDir: i.isDir })),
      })
      onToast(items.length === 1 ? `已剪切 ${items[0].name}` : `已剪切 ${items.length} 项`)
    },
    [session.sessionId, session.serverId, session.serverName, session.host, onToast]
  )

  const handlePaste = useCallback(
    async (targetDir: string) => {
      if (!clipboard || !session.sftpReady || pasting) return
      const conflictErr = checkPasteSelfConflict(clipboard, session, targetDir)
      if (conflictErr) {
        onToast(conflictErr, 'error')
        return
      }
      let targetEntries = allEntriesRef.current
      if (targetDir !== currentPathRef.current) {
        try {
          const listed = await api.sftpList(session.sessionId, targetDir)
          targetEntries = listed.entries || []
        } catch {
          targetEntries = []
        }
      }
      const conflicts = findPasteNameConflicts(clipboard.items, targetEntries)
      if (conflicts.length > 0) {
        const preview = conflicts.length <= 3 ? conflicts.join('、') : `${conflicts.slice(0, 3).join('、')} 等 ${conflicts.length} 项`
        const ok = await sftp.confirm({
          title: '覆盖确认',
          message: `目标目录已存在 ${preview}，是否覆盖？`,
          confirmLabel: '覆盖',
        })
        if (!ok) return
      }

      const clipSnap = clipboard
      setPasting(true)
      try {
        const req = buildPasteTransferRequest(clipSnap, session, targetDir)
        const res = await api.sftpTransferToServer(req)
        if (clipSnap.mode === 'cut' && res.moved) {
          clearSftpClipboardIfMatches(clipSnap)
        }
        const suffix = transferModeSuffix(res.transferMode)
        if (res.sourceDeleteWarn) {
          onToast(res.sourceDeleteWarn, 'error')
        } else if (clipSnap.mode === 'cut') {
          onToast(res.filesTransferred > 0 ? `已移动 (${res.filesTransferred} 项)${suffix}` : `已移动${suffix}`)
        } else {
          onToast(res.filesTransferred > 0 ? `已粘贴 (${res.filesTransferred} 项)${suffix}` : `已粘贴${suffix}`)
        }
        if (targetDir === currentPathRef.current) {
          void sftp.loadDir(currentPathRef.current, false, false, true)
        }
      } catch (err) {
        const msg = errMsg(err)
        if (msg.includes('传输已取消')) {
          onToast('已取消传输')
        } else {
          onToast(`粘贴失败: ${msg}`, 'error')
        }
      } finally {
        setPasting(false)
      }
    },
    [clipboard, session, pasting, onToast, sftp.confirm, sftp.loadDir]
  )

  const handleListKeyDown = useCallback(
    (e: React.KeyboardEvent<HTMLDivElement>) => {
      const target = e.target as HTMLElement | null
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT')) {
        return
      }
      if (e.key === 'Escape') {
        setContextMenu(null)
        setSelectedPaths(new Set())
        return
      }
      const mod = e.ctrlKey || e.metaKey
      if (!mod) return
      const key = e.key.toLowerCase()
      if (key === 'c') {
        const items = getSelectedEntries()
        if (items.length > 0) {
          e.preventDefault()
          handleCopyItems(items)
        }
      } else if (key === 'x') {
        const items = getSelectedEntries()
        if (items.length > 0) {
          e.preventDefault()
          handleCutItems(items)
        }
      } else if (key === 'v' && clipboard && session.sftpReady) {
        e.preventDefault()
        void handlePaste(currentPathRef.current)
      }
    },
    [getSelectedEntries, handleCopyItems, handleCutItems, clipboard, session.sftpReady, handlePaste]
  )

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
        onToast(`跨机传输完成 (${res.filesTransferred} 项)${transferModeSuffix(res.transferMode)}`)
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

  const isBottom = dock === 'bottom'
  const panelStyle: React.CSSProperties = isBottom
    ? { height: height > 0 ? `min(var(--gssh-sftp-height, ${height}px), 60%)` : 'min(var(--gssh-sftp-height, 228px), 60%)' }
    : { width: width > 0 ? `min(var(--gssh-sftp-width, ${width}px), 50%)` : 'min(var(--gssh-sftp-width, 268px), 50%)' }
  const panelClass = isBottom
    ? 'relative shrink-0 bg-ag-sidebar border-t border-ag-border flex flex-col w-full min-h-[140px] select-none'
    : 'relative shrink-0 bg-ag-sidebar border-l border-ag-border flex flex-col h-full min-w-[216px] select-none'
  const menuEntry = contextMenu?.entry ?? null
  const menuSelectedCount = menuEntry ? (selectedPaths.has(menuEntry.path) ? selectedPaths.size : 1) : 0

  return (
    <div
      style={panelStyle}
      onDragEnter={drag.handleDragEnter}
      onDragOver={drag.handleDragOver}
      onDragLeave={drag.handleDragLeave}
      onDrop={drag.handleDrop}
      className={panelClass}
    >
      <SftpHeader
        dock={dock}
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
        onToggleDock={onToggleDock}
        onClose={onClose}
      />

      <div
        tabIndex={0}
        onKeyDown={handleListKeyDown}
        onContextMenu={handleContextMenuEmpty}
        onClick={(e) => {
          if (e.target === e.currentTarget) setSelectedPaths(new Set())
        }}
        className="flex-1 overflow-y-auto outline-none"
      >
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
          <div className="h-full min-h-[72px] flex items-center justify-center text-xs text-ag-subtle">当前目录为空</div>
        ) : (
          <SftpFileList
            dock={dock}
            entries={sftp.visibleEntries}
            busyPaths={sftp.busyPaths}
            selectedPaths={selectedPaths}
            cutPaths={cutPaths}
            onOpenDir={sftp.handleOpenDir}
            onEditFile={sftp.handleEditFile}
            onDownload={sftp.handleDownload}
            onDownloadFolder={sftp.handleDownloadFolder}
            onCompress={sftp.handleCompress}
            onExtract={sftp.handleExtract}
            onChmod={sftp.handleChmod}
            onRename={sftp.handleRename}
            onDelete={sftp.handleDelete}
            onPeerTransfer={setPeerEntry}
            dropTargetDir={drag.dropTargetDir}
            onSelectEntry={handleSelectEntry}
            onContextMenuEntry={handleContextMenuEntry}
            onDragOutPointerDown={drag.onDragOutPointerDown}
            consumeSuppressedClick={drag.consumeSuppressedClick}
          />
        )}
      </div>

      {drag.isExternalDragOver && (
        <div className="pointer-events-none absolute inset-2 z-40 rounded-xl border-2 border-dashed border-ag-accent bg-ag-bg/75 backdrop-blur-[2px] flex flex-col items-center justify-center gap-2 text-ag-text">
          <Upload className="w-6 h-6 text-ag-accent" />
          <span className="text-xs font-medium px-3 text-center truncate max-w-full">
            松开上传到 {drag.dropTargetDir || sftp.currentPath}
          </span>
        </div>
      )}

      {drag.dragOutBadge &&
        createPortal(
          <div
            style={{ left: drag.dragOutBadge.x + 14, top: drag.dragOutBadge.y + 12 }}
            className="pointer-events-none fixed z-[90] inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-ag-panel border border-ag-borderStrong shadow-ag text-xs text-ag-text"
          >
            <Download className="w-3.5 h-3.5 text-ag-accent shrink-0" />
            <span className="truncate max-w-[200px]">拖到电脑释放下载 · {drag.dragOutBadge.label}</span>
          </div>,
          document.body
        )}

      <SftpTransferBar
        sessionId={session.sessionId}
        sessionStatus={session.status}
        onUploadDone={sftp.handleUploadProgressDone}
      />

      <div className="px-3 py-1.5 border-t border-ag-border/70 bg-ag-sidebar text-[10px] text-ag-subtle flex items-center justify-between gap-2">
        <span className="truncate">
          共 {sftp.visibleEntries.length} 项{selectedPaths.size > 1 ? ` · 已选 ${selectedPaths.size} 项` : ''}
        </span>
        {clipboard && (
          <span
            title={clipboard.srcServerName}
            className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border shrink-0 ${
              clipboard.mode === 'cut'
                ? 'bg-amber-500/10 text-amber-300 border-amber-500/25'
                : 'bg-sky-500/10 text-sky-300 border-sky-500/25'
            }`}
          >
            <span>
              {clipboard.mode === 'cut' ? '已剪切' : '已复制'} {clipboard.items.length} 项
            </span>
            <button
              type="button"
              onClick={clearSftpClipboard}
              title="清空"
              aria-label="清空剪贴板"
              className="hover:text-ag-text"
            >
              <X className="w-2.5 h-2.5" />
            </button>
          </span>
        )}
      </div>

      {contextMenu && (
        <SftpContextMenu
          x={contextMenu.x}
          y={contextMenu.y}
          entry={contextMenu.entry}
          selectedCount={menuSelectedCount}
          hasClipboard={clipboard !== null && !pasting}
          clipboardCount={clipboard?.items.length ?? 0}
          onClose={() => setContextMenu(null)}
          onCopy={() => handleCopyItems(getSelectedEntries(menuEntry))}
          onCut={() => handleCutItems(getSelectedEntries(menuEntry))}
          onPasteHere={() => void handlePaste(currentPathRef.current)}
          onPasteIntoDir={() => {
            if (menuEntry?.isDir) void handlePaste(menuEntry.path)
          }}
          onEditFile={sftp.handleEditFile}
          onDownload={sftp.handleDownload}
          onDownloadFolder={sftp.handleDownloadFolder}
          onPeerTransfer={setPeerEntry}
          onCompress={sftp.handleCompress}
          onChmod={sftp.handleChmod}
          onRename={sftp.handleRename}
          onDelete={sftp.handleDelete}
          onMkdir={sftp.handleMkdir}
          onUpload={sftp.handleUpload}
          onRefresh={sftp.handleRefresh}
        />
      )}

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
