import { useCallback, useRef, useState } from 'react'

function readNum(key: string, fallback: number, min: number, max: number): number {
  try {
    const raw = window.localStorage.getItem(key)
    const n = raw ? Number(raw) : NaN
    if (Number.isFinite(n)) return Math.max(min, Math.min(max, Math.round(n)))
  } catch { /* ignore */ }
  return fallback
}

function readBool(key: string, fallback: boolean): boolean {
  try {
    const raw = window.localStorage.getItem(key)
    if (raw === '1' || raw === 'true') return true
    if (raw === '0' || raw === 'false') return false
  } catch { /* ignore */ }
  return fallback
}

function saveStr(key: string, val: string) {
  try { window.localStorage.setItem(key, val) } catch { /* ignore */ }
}

export type SftpDock = 'bottom' | 'right'

function readDock(key: string, fallback: SftpDock): SftpDock {
  try {
    const raw = window.localStorage.getItem(key)
    if (raw === 'bottom' || raw === 'right') return raw
  } catch { /* ignore */ }
  return fallback
}

export function useLayoutState() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(() => readBool('gssh.sidebarCollapsed', false))
  const [sidebarWidth, setSidebarWidth] = useState(() => readNum('gssh.sidebarWidth', 236, 180, 440))
  const [sftpDock, setSftpDock] = useState<SftpDock>(() => readDock('gssh.sftpDock', 'bottom'))
  const [sftpWidth, setSftpWidth] = useState(() => readNum('gssh.sftpWidth', 268, 220, 540))
  const [sftpHeight, setSftpHeight] = useState(() => readNum('gssh.sftpHeight', 228, 140, 480))
  const [drawerWidth, setDrawerWidth] = useState(() => readNum('gssh.drawerWidth', 360, 260, 560))

  const sftpDockRef = useRef(sftpDock)
  sftpDockRef.current = sftpDock
  const sftpWidthRef = useRef(sftpWidth)
  sftpWidthRef.current = sftpWidth
  const sftpHeightRef = useRef(sftpHeight)
  sftpHeightRef.current = sftpHeight
  const drawerWidthRef = useRef(drawerWidth)
  drawerWidthRef.current = drawerWidth

  const toggleSidebar = useCallback(() => {
    setSidebarCollapsed((prev) => {
      const next = !prev
      saveStr('gssh.sidebarCollapsed', next ? '1' : '0')
      return next
    })
  }, [])

  const toggleSftpDock = useCallback(() => {
    setSftpDock((prev) => {
      const next: SftpDock = prev === 'bottom' ? 'right' : 'bottom'
      sftpDockRef.current = next
      saveStr('gssh.sftpDock', next)
      return next
    })
  }, [])

  const commitSidebarWidth = useCallback((w: number) => {
    setSidebarWidth(w)
    saveStr('gssh.sidebarWidth', String(w))
  }, [])

  const commitSftpWidth = useCallback((w: number) => {
    sftpWidthRef.current = w
    setSftpWidth(w)
    saveStr('gssh.sftpWidth', String(w))
  }, [])

  const commitSftpHeight = useCallback((h: number) => {
    sftpHeightRef.current = h
    setSftpHeight(h)
    saveStr('gssh.sftpHeight', String(h))
  }, [])

  const commitDrawerWidth = useCallback((w: number) => {
    drawerWidthRef.current = w
    setDrawerWidth(w)
    saveStr('gssh.drawerWidth', String(w))
  }, [])

  const estimateInitialPty = useCallback(
    (container: HTMLDivElement | null, fontSize: number, withSftp: boolean, withDrawer: boolean) => {
      const rect = container?.getBoundingClientRect()
      const fs = Math.max(10, fontSize || 14)
      const sftpSubW = withSftp && sftpDockRef.current === 'right' ? sftpWidthRef.current : 0
      const sftpSubH = withSftp && sftpDockRef.current === 'bottom' ? sftpHeightRef.current : 0
      const availW = (rect?.width || 960) - sftpSubW - (withDrawer ? drawerWidthRef.current : 0) - 36
      const availH = (rect?.height || 620) - sftpSubH - 64
      const cols = Math.max(60, Math.min(240, Math.floor(availW / (fs * 0.62))))
      const rows = Math.max(14, Math.min(80, Math.floor(availH / (fs * 1.15))))
      return { cols, rows }
    },
    []
  )

  return {
    sidebarCollapsed,
    sidebarWidth,
    setSidebarWidth,
    sftpDock,
    sftpWidth,
    setSftpWidth,
    sftpHeight,
    setSftpHeight,
    drawerWidth,
    setDrawerWidth,
    toggleSidebar,
    toggleSftpDock,
    commitSidebarWidth,
    commitSftpWidth,
    commitSftpHeight,
    commitDrawerWidth,
    estimateInitialPty,
  }
}
