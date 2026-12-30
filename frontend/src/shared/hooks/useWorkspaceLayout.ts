import { useCallback, useEffect, useLayoutEffect, useRef } from 'react'

interface LayoutApi {
  sftpWidth: number
  sftpHeight: number
  drawerWidth: number
  commitSftpWidth: (w: number) => void
  commitSftpHeight: (h: number) => void
  commitDrawerWidth: (w: number) => void
}

/** Live-resize helpers for the SFTP pane and right drawer (CSS var / inline width, committed on release). */
export function useWorkspaceLayout(lay: LayoutApi, drawerDeps: unknown[], locked: boolean) {
  const wsRef = useRef<HTMLDivElement | null>(null)
  const drawerRef = useRef<HTMLDivElement | null>(null)

  useLayoutEffect(() => {
    wsRef.current?.style.setProperty('--gssh-sftp-width', `${lay.sftpWidth}px`)
  }, [lay.sftpWidth, locked])

  useLayoutEffect(() => {
    wsRef.current?.style.setProperty('--gssh-sftp-height', `${lay.sftpHeight}px`)
  }, [lay.sftpHeight, locked])

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useLayoutEffect(() => {
    if (drawerRef.current) drawerRef.current.style.width = `${lay.drawerWidth}px`
  }, [lay.drawerWidth, locked, ...drawerDeps])

  const previewSftpWidth = useCallback((w: number) => {
    wsRef.current?.style.setProperty('--gssh-sftp-width', `${w}px`)
  }, [])
  const commitSftpWidth = useCallback((w: number) => {
    wsRef.current?.style.setProperty('--gssh-sftp-width', `${w}px`)
    lay.commitSftpWidth(w)
  }, [lay.commitSftpWidth])
  const previewSftpHeight = useCallback((h: number) => {
    wsRef.current?.style.setProperty('--gssh-sftp-height', `${h}px`)
  }, [])
  const commitSftpHeight = useCallback((h: number) => {
    wsRef.current?.style.setProperty('--gssh-sftp-height', `${h}px`)
    lay.commitSftpHeight(h)
  }, [lay.commitSftpHeight])
  const previewDrawerWidth = useCallback((w: number) => {
    if (drawerRef.current) drawerRef.current.style.width = `${w}px`
  }, [])
  const commitDrawerWidth = useCallback((w: number) => {
    if (drawerRef.current) drawerRef.current.style.width = `${w}px`
    lay.commitDrawerWidth(w)
  }, [lay.commitDrawerWidth])

  return {
    wsRef,
    drawerRef,
    previewSftpWidth,
    commitSftpWidth,
    previewSftpHeight,
    commitSftpHeight,
    previewDrawerWidth,
    commitDrawerWidth,
  }
}

/** Cmd+, opens settings on macOS; closes overlays when the vault locks. */
export function useSettingsShortcut(locked: boolean, openSettings: () => void, onLocked: () => void) {
  useEffect(() => {
    if (locked) {
      onLocked()
      return
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229 || e.defaultPrevented) return
      if (e.metaKey && !e.ctrlKey && !e.altKey && !e.shiftKey && e.key === ',') {
        if (document.querySelector('[role="dialog"]')) return
        e.preventDefault()
        openSettings()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [locked])
}
