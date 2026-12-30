import React, { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import {
  Archive,
  ArrowRightLeft,
  ClipboardPaste,
  Copy,
  Download,
  Edit2,
  FileEdit,
  FolderDown,
  FolderPlus,
  RefreshCw,
  Scissors,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react'
import type { SFTPFileEntry } from '../../types'

interface Props {
  x: number
  y: number
  entry: SFTPFileEntry | null
  selectedCount: number
  hasClipboard: boolean
  clipboardCount: number
  onClose: () => void
  onCopy: () => void
  onCut: () => void
  onPasteHere: () => void
  onPasteIntoDir: () => void
  onEditFile: (entry: SFTPFileEntry) => void
  onDownload: (entry: SFTPFileEntry) => void
  onDownloadFolder: (entry: SFTPFileEntry) => void
  onPeerTransfer: (entry: SFTPFileEntry) => void
  onCompress: (entry: SFTPFileEntry) => void
  onAlignPerms: (entry: SFTPFileEntry) => void
  onRename: (entry: SFTPFileEntry) => void
  onDelete: (entry: SFTPFileEntry) => void
  onMkdir: () => void
  onUpload: () => void
  onRefresh: () => void
}

const itemCls =
  'w-full px-3 py-1.5 flex items-center gap-2 text-left text-xs transition hover:bg-ag-hover disabled:opacity-40 disabled:pointer-events-none'
const sepCls = 'my-1 border-t border-ag-border/70'

export const SftpContextMenu: React.FC<Props> = ({
  x,
  y,
  entry,
  selectedCount,
  hasClipboard,
  clipboardCount,
  onClose,
  onCopy,
  onCut,
  onPasteHere,
  onPasteIntoDir,
  onEditFile,
  onDownload,
  onDownloadFolder,
  onPeerTransfer,
  onCompress,
  onAlignPerms,
  onRename,
  onDelete,
  onMkdir,
  onUpload,
  onRefresh,
}) => {
  const menuRef = useRef<HTMLDivElement | null>(null)
  const [pos, setPos] = useState({ left: x, top: y })

  useLayoutEffect(() => {
    const el = menuRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    const pad = 8
    const maxLeft = Math.max(pad, window.innerWidth - rect.width - pad)
    const maxTop = Math.max(pad, window.innerHeight - rect.height - pad)
    setPos({
      left: Math.min(Math.max(pad, x), maxLeft),
      top: Math.min(Math.max(pad, y), maxTop),
    })
  }, [x, y, entry, hasClipboard, selectedCount])

  useEffect(() => {
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && menuRef.current.contains(e.target as Node)) return
      onClose()
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    const onDismiss = () => onClose()
    document.addEventListener('mousedown', onPointerDown, true)
    document.addEventListener('contextmenu', onPointerDown, true)
    document.addEventListener('keydown', onKeyDown, true)
    window.addEventListener('scroll', onDismiss, true)
    window.addEventListener('blur', onDismiss)
    return () => {
      document.removeEventListener('mousedown', onPointerDown, true)
      document.removeEventListener('contextmenu', onPointerDown, true)
      document.removeEventListener('keydown', onKeyDown, true)
      window.removeEventListener('scroll', onDismiss, true)
      window.removeEventListener('blur', onDismiss)
    }
  }, [onClose])

  const run = (fn: () => void) => {
    onClose()
    fn()
  }

  const countSuffix = selectedCount > 1 ? ` (${selectedCount} 项)` : ''
  const pasteSuffix = clipboardCount > 1 ? ` (${clipboardCount} 项)` : ''

  return createPortal(
    <div
      ref={menuRef}
      role="menu"
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => e.preventDefault()}
      className="fixed z-[70] min-w-[172px] bg-ag-panel border border-ag-borderStrong rounded-xl shadow-ag py-1 text-ag-text select-none"
    >
      {entry ? (
        <>
          <button type="button" role="menuitem" className={itemCls} onClick={() => run(onCopy)}>
            <Copy className="w-3.5 h-3.5 text-ag-muted shrink-0" />
            <span>复制{countSuffix}</span>
          </button>
          <button type="button" role="menuitem" className={itemCls} onClick={() => run(onCut)}>
            <Scissors className="w-3.5 h-3.5 text-ag-muted shrink-0" />
            <span>剪切{countSuffix}</span>
          </button>
          {hasClipboard && (
            <>
              <button type="button" role="menuitem" className={itemCls} onClick={() => run(onPasteHere)}>
                <ClipboardPaste className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                <span>粘贴{pasteSuffix}</span>
              </button>
              {entry.isDir && (
                <button type="button" role="menuitem" className={itemCls} onClick={() => run(onPasteIntoDir)}>
                  <ClipboardPaste className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span>粘贴到此目录</span>
                </button>
              )}
            </>
          )}

          {selectedCount <= 1 && (
            <>
              <div className={sepCls} />
              {!entry.isDir && (
                <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onEditFile(entry))}>
                  <FileEdit className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
                  <span>编辑</span>
                </button>
              )}
              {entry.isDir ? (
                <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onDownloadFolder(entry))}>
                  <FolderDown className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                  <span>下载文件夹</span>
                </button>
              ) : (
                <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onDownload(entry))}>
                  <Download className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                  <span>下载</span>
                </button>
              )}
              <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onPeerTransfer(entry))}>
                <ArrowRightLeft className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>跨机传输</span>
              </button>
              <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onCompress(entry))}>
                <Archive className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>压缩</span>
              </button>
              <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onAlignPerms(entry))}>
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>同步权限</span>
              </button>
              <button type="button" role="menuitem" className={itemCls} onClick={() => run(() => onRename(entry))}>
                <Edit2 className="w-3.5 h-3.5 text-ag-muted shrink-0" />
                <span>重命名</span>
              </button>
              <div className={sepCls} />
              <button
                type="button"
                role="menuitem"
                className={`${itemCls} text-rose-400 hover:bg-rose-500/15`}
                onClick={() => run(() => onDelete(entry))}
              >
                <Trash2 className="w-3.5 h-3.5 shrink-0" />
                <span>删除</span>
              </button>
            </>
          )}
        </>
      ) : (
        <>
          <button
            type="button"
            role="menuitem"
            disabled={!hasClipboard}
            className={itemCls}
            onClick={() => run(onPasteHere)}
          >
            <ClipboardPaste className="w-3.5 h-3.5 text-sky-400 shrink-0" />
            <span>粘贴{hasClipboard ? pasteSuffix : ''}</span>
          </button>
          <div className={sepCls} />
          <button type="button" role="menuitem" className={itemCls} onClick={() => run(onMkdir)}>
            <FolderPlus className="w-3.5 h-3.5 text-ag-muted shrink-0" />
            <span>新建文件夹</span>
          </button>
          <button type="button" role="menuitem" className={itemCls} onClick={() => run(onUpload)}>
            <Upload className="w-3.5 h-3.5 text-ag-muted shrink-0" />
            <span>上传</span>
          </button>
          <button type="button" role="menuitem" className={itemCls} onClick={() => run(onRefresh)}>
            <RefreshCw className="w-3.5 h-3.5 text-ag-muted shrink-0" />
            <span>刷新</span>
          </button>
        </>
      )}
    </div>,
    document.body
  )
}
