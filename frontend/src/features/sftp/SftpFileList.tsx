import React from 'react'
import { Archive, ArrowRightLeft, Download, Edit2, File, FileArchive, FileCode2, FileEdit, Folder, FolderDown, Loader2, ShieldCheck, Trash2 } from 'lucide-react'
import type { SFTPFileEntry } from '../../types'
import type { SftpDock } from '../../shared/hooks/useLayoutState'
import { formatBytes } from '../terminal/autocomplete'
import { isMacPlatform } from '../../shared/utils/errors'

interface Props {
  dock?: SftpDock
  entries: SFTPFileEntry[]
  busyPaths: Set<string>
  selectedPaths?: Set<string>
  cutPaths?: Set<string>
  onOpenDir: (path: string) => void
  onEditFile: (entry: SFTPFileEntry) => void
  onDownload: (entry: SFTPFileEntry) => void
  onDownloadFolder: (entry: SFTPFileEntry) => void
  onCompress: (entry: SFTPFileEntry) => void
  onExtract: (entry: SFTPFileEntry) => void
  onChmod: (entry: SFTPFileEntry) => void
  onRename: (entry: SFTPFileEntry) => void
  onDelete: (entry: SFTPFileEntry) => void
  onPeerTransfer?: (entry: SFTPFileEntry) => void
  dropTargetDir?: string | null
  onSelectEntry?: (entry: SFTPFileEntry, e: React.MouseEvent) => void
  onContextMenuEntry?: (entry: SFTPFileEntry, e: React.MouseEvent) => void
  onDragOutPointerDown?: (entry: SFTPFileEntry, e: React.PointerEvent) => void
  consumeSuppressedClick?: () => boolean
}

function isArchiveFile(name: string): boolean {
  return /\.(zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar|7z|gz)$/i.test(name)
}

function isEditableTextFile(name: string): boolean {
  const lower = name.toLowerCase()
  if (/^(dockerfile|makefile|caddyfile|vagrantfile|readme|license|\.env(\..*)?|\.gitignore|\.bashrc|\.zshrc|\.profile)$/.test(lower)) {
    return true
  }
  return /\.(txt|md|log|conf|cfg|ini|env|json|yaml|yml|toml|xml|sh|bash|zsh|py|go|rs|ts|tsx|js|jsx|css|scss|html|sql|service|timer|socket|nginx|php|rb|java|c|h|cpp|properties|csv)$/i.test(lower)
}

function fileIcon(entry: SFTPFileEntry) {
  if (entry.isDir) return <Folder className="w-4 h-4 text-sky-400 shrink-0" />
  const lower = entry.name.toLowerCase()
  if (isArchiveFile(lower) || lower.endsWith('.rar')) return <FileArchive className="w-4 h-4 text-amber-400 shrink-0" />
  if (isEditableTextFile(lower)) return <FileCode2 className="w-4 h-4 text-indigo-300 shrink-0" />
  return <File className="w-4 h-4 text-ag-muted shrink-0" />
}

const actBtn = 'p-1 rounded text-ag-muted disabled:opacity-40'
const badgeCls = 'text-[9px] px-1 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/25 shrink-0'

export const SftpFileList: React.FC<Props> = React.memo(({
  dock = 'right',
  entries,
  busyPaths,
  selectedPaths,
  cutPaths,
  onOpenDir,
  onEditFile,
  onDownload,
  onDownloadFolder,
  onCompress,
  onExtract,
  onChmod,
  onRename,
  onDelete,
  onPeerTransfer,
  dropTargetDir,
  onSelectEntry,
  onContextMenuEntry,
  onDragOutPointerDown,
  consumeSuppressedClick,
}) => (
  <div className={dock === 'bottom' ? 'grid grid-cols-[repeat(auto-fill,minmax(240px,1fr))] gap-1 p-1.5' : 'divide-y divide-ag-border/35'}>
    {entries.map((entry) => {
      const archive = !entry.isDir && isArchiveFile(entry.name)
      const editable = !entry.isDir && !archive && isEditableTextFile(entry.name)
      const isBusy = busyPaths.has(entry.path)
      const isSelected = Boolean(selectedPaths?.has(entry.path))
      const isCut = Boolean(cutPaths?.has(entry.path))
      const isDropTarget = Boolean(entry.isDir && dropTargetDir === entry.path)

      return (
        <div
          key={entry.path}
          data-drop-dir={entry.isDir ? entry.path : undefined}
          onPointerDown={(e) => {
            if (!isBusy) onDragOutPointerDown?.(entry, e)
          }}
          onClick={(e) => {
            if (consumeSuppressedClick?.()) return
            if (e.ctrlKey || e.metaKey || e.shiftKey) {
              onSelectEntry?.(entry, e)
              return
            }
            onSelectEntry?.(entry, e)
            if (!isBusy && entry.isDir) onOpenDir(entry.path)
          }}
          onContextMenu={(e) => {
            e.preventDefault()
            e.stopPropagation()
            onContextMenuEntry?.(entry, e)
          }}
          onDoubleClick={() => {
            if (isBusy || entry.isDir) return
            if (archive) onExtract(entry)
            else if (editable) onEditFile(entry)
            else onDownload(entry)
          }}
          title={archive ? '双击解压' : editable ? `双击编辑 · ${isMacPlatform() ? '⌘S' : 'Ctrl+S'} 保存` : entry.isDir ? '单击进入目录' : '双击下载'}
          className={`group relative px-2.5 py-1.5 flex items-center justify-between gap-2 text-xs transition cursor-pointer ${
            dock === 'bottom' ? 'rounded-lg border' : ''
          } ${
            isDropTarget
              ? dock === 'bottom'
                ? 'bg-ag-accent/20 border-ag-accent/60'
                : 'bg-ag-accent/20 ring-1 ring-inset ring-ag-accent/60'
              : isSelected
              ? dock === 'bottom'
                ? 'bg-ag-accent/15 border-ag-accent/40 hover:bg-ag-accent/20'
                : 'bg-ag-accent/15 hover:bg-ag-accent/20'
              : dock === 'bottom'
              ? 'border-transparent hover:border-ag-border/80 hover:bg-ag-panel/80'
              : 'hover:bg-ag-elevated/80'
          } ${isCut ? 'opacity-50' : ''}`}
        >
          <div className="flex items-center gap-2 min-w-0 flex-1">
            {isBusy ? <Loader2 className="w-4 h-4 text-amber-400 animate-spin shrink-0" /> : fileIcon(entry)}
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 min-w-0">
                <span className="text-ag-text truncate font-medium">{entry.name}</span>
                {(isBusy || archive) && <span className={badgeCls}>{isBusy ? '处理中...' : '双击解压'}</span>}
              </div>
              <div className="text-[10px] font-mono text-ag-subtle truncate">{entry.mode}</div>
            </div>
          </div>

          <span className="font-mono text-[10px] tabular-nums text-ag-muted bg-ag-input/80 border border-ag-border/60 rounded px-1 py-0.5 min-w-[48px] text-right shrink-0 transition-opacity group-hover:opacity-0">
            {entry.isDir ? '目录' : formatBytes(entry.size)}
          </span>

          <div
            data-sftp-actions
            onClick={(e) => e.stopPropagation()}
            onDoubleClick={(e) => e.stopPropagation()}
            className="hidden group-hover:flex items-center gap-0.5 shrink-0 absolute right-1.5 top-1/2 -translate-y-1/2 bg-ag-panel/95 backdrop-blur-sm border border-ag-border rounded-md px-0.5 py-0.5 shadow-sm z-10"
          >
            {!entry.isDir && (
              <button onClick={() => onEditFile(entry)} disabled={isBusy} title="在线编辑" className={`${actBtn} hover:bg-indigo-500/20 hover:text-indigo-300`}>
                <FileEdit className="w-3.5 h-3.5" />
              </button>
            )}
            {entry.isDir ? (
              <button onClick={() => onDownloadFolder(entry)} disabled={isBusy} title="下载文件夹" className={`${actBtn} hover:bg-sky-500/20 hover:text-sky-300`}>
                <FolderDown className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button onClick={() => onDownload(entry)} disabled={isBusy} title="下载到本地" className={`${actBtn} hover:bg-sky-500/20 hover:text-sky-300`}>
                <Download className="w-3.5 h-3.5" />
              </button>
            )}
            {onPeerTransfer && (
              <button onClick={() => onPeerTransfer(entry)} disabled={isBusy} title="跨机传输" className={`${actBtn} hover:bg-cyan-500/20 hover:text-cyan-300`}>
                <ArrowRightLeft className="w-3.5 h-3.5" />
              </button>
            )}
            <button onClick={() => onCompress(entry)} disabled={isBusy} title="压缩" className={`${actBtn} hover:bg-amber-500/20 hover:text-amber-300`}>
              <Archive className="w-3.5 h-3.5" />
            </button>
            <button onClick={() => onChmod(entry)} disabled={isBusy} title="修改权限" className={`${actBtn} hover:bg-emerald-500/20 hover:text-emerald-300`}>
              <ShieldCheck className="w-3.5 h-3.5" />
            </button>
            <button onClick={() => onRename(entry)} disabled={isBusy} title="重命名" className={`${actBtn} hover:bg-ag-hover hover:text-ag-text`}>
              <Edit2 className="w-3.5 h-3.5" />
            </button>
            <button onClick={() => onDelete(entry)} disabled={isBusy} title="删除" className={`${actBtn} hover:bg-rose-500/20 hover:text-rose-400`}>
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )
    })}
  </div>
))
