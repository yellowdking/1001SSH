import React, { useCallback, useEffect, useRef, useState } from 'react'
import type { SFTPFileEntry } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

const DRAG_OUT_THRESHOLD_PX = 6

export interface DragOutBadgeState {
  x: number
  y: number
  label: string
}

function folderBaseName(dir: string): string {
  const cleaned = dir.replace(/[\\/]+$/, '')
  const idx = Math.max(cleaned.lastIndexOf('\\'), cleaned.lastIndexOf('/'))
  return idx >= 0 ? cleaned.slice(idx + 1) || cleaned : cleaned
}

interface Options {
  sessionId: string
  sftpReady: boolean
  getSelectedForDrag: (entry: SFTPFileEntry) => SFTPFileEntry[]
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export function useSftpDragTransfer({ sessionId, sftpReady, getSelectedForDrag, onToast }: Options) {
  const [isExternalDragOver, setIsExternalDragOver] = useState(false)
  const [dropTargetDir, setDropTargetDir] = useState<string | null>(null)
  const [dragOutBadge, setDragOutBadge] = useState<DragOutBadgeState | null>(null)
  const dragDepthRef = useRef(0)
  const suppressClickUntilRef = useRef(0)
  const lastDropTargetRef = useRef<{ dir: string; ts: number } | null>(null)

  const consumeSuppressedClick = useCallback(() => {
    if (Date.now() < suppressClickUntilRef.current) {
      suppressClickUntilRef.current = 0
      return true
    }
    return false
  }, [])

  const consumeDropTargetDir = useCallback(() => {
    const hit = lastDropTargetRef.current
    lastDropTargetRef.current = null
    if (hit && Date.now() - hit.ts <= 800) {
      return hit.dir
    }
    return null
  }, [])

  const clearExternalDrag = useCallback(() => {
    dragDepthRef.current = 0
    setIsExternalDragOver(false)
    setDropTargetDir(null)
  }, [])

  const isFileDrag = (e: React.DragEvent) => Array.from(e.dataTransfer?.types || []).includes('Files')

  const handleDragEnter = useCallback((e: React.DragEvent) => {
    if (!sftpReady || !isFileDrag(e)) return
    e.preventDefault()
    dragDepthRef.current += 1
    setIsExternalDragOver(true)
  }, [sftpReady])

  const handleDragOver = useCallback((e: React.DragEvent) => {
    if (!sftpReady || !isFileDrag(e)) return
    e.preventDefault()
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy'
    const el = e.target as HTMLElement | null
    const dir = el?.closest?.('[data-drop-dir]')?.getAttribute('data-drop-dir') || null
    lastDropTargetRef.current = dir ? { dir, ts: Date.now() } : null
    setDropTargetDir(dir)
  }, [sftpReady])

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    if (!sftpReady || !isFileDrag(e)) return
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1)
    if (dragDepthRef.current === 0) {
      lastDropTargetRef.current = null
      setIsExternalDragOver(false)
      setDropTargetDir(null)
    }
  }, [sftpReady])

  const handleDrop = useCallback((e: React.DragEvent) => {
    if (!sftpReady || !isFileDrag(e)) return
    e.preventDefault()
    clearExternalDrag()
  }, [sftpReady, clearExternalDrag])

  const dragStateRef = useRef<{
    pointerId: number
    startX: number
    startY: number
    dragging: boolean
    items: SFTPFileEntry[]
    captureEl: HTMLElement | null
  } | null>(null)

  const finishDragOut = useCallback(async (items: SFTPFileEntry[]) => {
    try {
      const res = await api.sftpDragOutDownload(
        sessionId,
        items.map((it) => ({ path: it.path, name: it.name, isDir: it.isDir }))
      )
      if (res.cancelled || !res.targetDir) return
      const name = folderBaseName(res.targetDir)
      onToast(items.length > 1 ? `已下载 ${items.length} 项到 ${name}` : `已下载到 ${name}`)
    } catch (err) {
      const msg = errMsg(err)
      onToast(msg.includes('传输已取消') ? '已取消传输' : `下载失败: ${msg}`, msg.includes('传输已取消') ? 'info' : 'error')
    }
  }, [sessionId, onToast])

  const cleanupPointerDrag = useCallback(() => {
    const st = dragStateRef.current
    if (st?.captureEl) {
      try {
        if (st.captureEl.hasPointerCapture(st.pointerId)) {
          st.captureEl.releasePointerCapture(st.pointerId)
        }
      } catch {
        /**/
      }
    }
    dragStateRef.current = null
    setDragOutBadge(null)
  }, [])

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const st = dragStateRef.current
      if (!st || e.pointerId !== st.pointerId) return
      if (!st.dragging) {
        const dx = e.clientX - st.startX
        const dy = e.clientY - st.startY
        if (Math.hypot(dx, dy) < DRAG_OUT_THRESHOLD_PX) return
        st.dragging = true
        try {
          st.captureEl?.setPointerCapture(st.pointerId)
        } catch {
          /**/
        }
      }
      const label = st.items.length > 1 ? `${st.items.length} 项` : st.items[0].name
      setDragOutBadge({ x: e.clientX, y: e.clientY, label })
    }

    const onUp = (e: PointerEvent) => {
      const st = dragStateRef.current
      if (!st || e.pointerId !== st.pointerId) return
      const wasDragging = st.dragging
      const items = st.items
      cleanupPointerDrag()
      if (!wasDragging) return
      suppressClickUntilRef.current = Date.now() + 250
      const outside =
        e.clientX < 0 ||
        e.clientY < 0 ||
        e.clientX > window.innerWidth ||
        e.clientY > window.innerHeight
      if (outside && items.length > 0) {
        void finishDragOut(items)
      }
    }

    const onCancel = () => cleanupPointerDrag()
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
    window.addEventListener('pointercancel', onCancel)
    return () => {
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerup', onUp)
      window.removeEventListener('pointercancel', onCancel)
      cleanupPointerDrag()
    }
  }, [cleanupPointerDrag, finishDragOut])

  const onDragOutPointerDown = useCallback((entry: SFTPFileEntry, e: React.PointerEvent) => {
    if (!sftpReady || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey) return
    const target = e.target as HTMLElement | null
    if (target?.closest?.('[data-sftp-actions]')) return
    const items = getSelectedForDrag(entry)
    if (items.length === 0) return
    dragStateRef.current = {
      pointerId: e.pointerId,
      startX: e.clientX,
      startY: e.clientY,
      dragging: false,
      items,
      captureEl: e.currentTarget as HTMLElement,
    }
  }, [sftpReady, getSelectedForDrag])

  return {
    isExternalDragOver,
    dropTargetDir,
    dragOutBadge,
    clearExternalDrag,
    handleDragEnter,
    handleDragOver,
    handleDragLeave,
    handleDrop,
    onDragOutPointerDown,
    consumeSuppressedClick,
    consumeDropTargetDir,
  }
}
