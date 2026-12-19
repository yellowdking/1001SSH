import { useCallback, useEffect, useRef, useState } from 'react'
import type { SessionInfo } from '../../types'
import { api } from '../../wailsApi'
import type { SliceContext } from '../../shared/hooks/sliceContext'
import { clearAllTerminalBuffers, discardTerminalBuffer, pushTerminalData } from './terminalStream'

export function useTerminalSlice(
  { lockedRef }: SliceContext,
  autoOpenSftp: boolean,
  onSftpReady: (sessionId: string) => void
) {
  const [sessions, setSessions] = useState<SessionInfo[]>([])
  const [activeSessionId, setActiveSessionId] = useState<string | null>(null)
  const closedSessionIdsRef = useRef<Set<string>>(new Set())
  const sessionsRef = useRef<SessionInfo[]>([])
  sessionsRef.current = sessions
  const autoOpenSftpRef = useRef(autoOpenSftp)
  autoOpenSftpRef.current = autoOpenSftp
  const onSftpReadyRef = useRef(onSftpReady)
  onSftpReadyRef.current = onSftpReady

  const resetSessions = useCallback(() => {
    for (const s of sessionsRef.current) {
      closedSessionIdsRef.current.add(s.sessionId)
      discardTerminalBuffer(s.sessionId)
    }
    clearAllTerminalBuffers()
    sessionsRef.current = []
    setSessions([])
    setActiveSessionId(null)
  }, [])

  useEffect(() => {
    const unsubStatus = api.onEvent<SessionInfo>('session:status', (info) => {
      if (closedSessionIdsRef.current.has(info.sessionId)) return
      if (lockedRef.current && !sessionsRef.current.some((s) => s.sessionId === info.sessionId)) return
      setSessions((prev) => {
        const idx = prev.findIndex((s) => s.sessionId === info.sessionId)
        if (idx === -1) return [...prev, info]
        const next = [...prev]
        next[idx] = info
        return next
      })
      if (info.status === 'connected' && info.sftpReady && autoOpenSftpRef.current) {
        onSftpReadyRef.current(info.sessionId)
      }
    })
    const unsubTermData = api.onEvent<{ sessionId: string; data: string }>('terminal:data', (p) => {
      if (!p?.sessionId || !p.data || closedSessionIdsRef.current.has(p.sessionId)) return
      if (lockedRef.current && !sessionsRef.current.some((s) => s.sessionId === p.sessionId)) return
      pushTerminalData(p.sessionId, p.data)
    })
    return () => {
      unsubStatus()
      unsubTermData()
    }
  }, [lockedRef])

  return { sessions, setSessions, activeSessionId, setActiveSessionId, closedSessionIdsRef, sessionsRef, resetSessions }
}