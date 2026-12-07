import { useCallback, useEffect, useRef, useState } from 'react'
import type { BatchExecRequest, BatchExecResult, ServerView, SessionInfo } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

export function extractServerGroups(servers: ServerView[]): string[] {
  const set = new Set<string>()
  for (const s of servers) {
    set.add(s.group?.trim() || '默认分组')
  }
  return Array.from(set).sort((a, b) => a.localeCompare(b))
}

export function toggleServerSelection(selected: string[], serverId: string): string[] {
  return selected.includes(serverId)
    ? selected.filter((id) => id !== serverId)
    : [...selected, serverId]
}

export function selectGroupServers(servers: ServerView[], group: string): string[] {
  return servers
    .filter((s) => (s.group?.trim() || '默认分组') === group)
    .map((s) => s.id)
}

export function formatBatchResultBadge(r: BatchExecResult): string {
  if (r.ok) return `成功 ${r.durationMs}ms`
  return r.exitCode && r.exitCode !== 0 ? `失败 (${r.exitCode})` : '失败'
}

export function getBroadcastTargetIds(sessions: SessionInfo[], broadcastEnabled: boolean): string[] {
  if (!broadcastEnabled || sessions.length < 2) return []
  const connected = sessions.filter((s) => s.status === 'connected').map((s) => s.sessionId)
  return connected.length >= 2 ? connected : []
}

export function isAutomaticTerminalReply(data: string): boolean {
  if (!data || data.charCodeAt(0) !== 0x1b) return false
  return (
    data === '\x1b[I' ||
    data === '\x1b[O' ||
    /^\x1b\[\??\d+n$/.test(data) ||
    /^\x1b\[\??\d+;\d+(?:;\d+)?R$/.test(data) ||
    /^\x1b\[[?>=][\d;]*c$/.test(data) ||
    /^\x1b\[\??\d+;\d+\$y$/.test(data) ||
    /^\x1b\[[468];\d+;\d+t$/.test(data) ||
    /^\x1b(?:\]\d+;|P[01]\+\$r)[\s\S]*(?:\x07|\x1b\\)$/.test(data)
  )
}

export interface BatchDeps {
  exec: (req: BatchExecRequest) => Promise<BatchExecResult[]>
  broadcast: (sessionIds: string[], data: string) => Promise<number>
}

export function createBatchActions(deps: BatchDeps) {
  return {
    exec: async (req: BatchExecRequest): Promise<BatchExecResult[]> => {
      const cmd = req.command.trim()
      if (!cmd) throw new Error('请输入执行命令')
      if (!req.serverIds.length && !req.group) throw new Error('请选择服务器')
      return (await deps.exec({ ...req, command: cmd })) || []
    },
    broadcast: async (sessionIds: string[], data: string): Promise<number> => {
      if (!data || sessionIds.length === 0) return 0
      return deps.broadcast(sessionIds, data)
    },
  }
}

const defaultDeps: BatchDeps = {
  exec: (req) => api.batchExecServers(req),
  broadcast: (sessionIds, data) => api.broadcastTerminalInput(sessionIds, data),
}

export function useBatchSlice(
  sessions: SessionInfo[],
  locked: boolean,
  onToast: (msg: string, type?: 'info' | 'error') => void
) {
  const [batchOpen, setBatchOpen] = useState(false)
  const [initialCommand, setInitialCommand] = useState('')
  const [broadcastEnabled, setBroadcastEnabled] = useState(false)
  const [running, setRunning] = useState(false)
  const [results, setResults] = useState<BatchExecResult[]>([])
  const mountedRef = useRef(true)
  const actionsRef = useRef(createBatchActions(defaultDeps))

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (locked || sessions.length < 2) {
      setBroadcastEnabled(false)
    }
    if (locked) {
      setBatchOpen(false)
      setInitialCommand('')
      setResults([])
    }
  }, [locked, sessions.length])

  const runBatch = useCallback(
    async (serverIds: string[], command: string) => {
      setRunning(true)
      try {
        const res = await actionsRef.current.exec({ serverIds, command })
        if (mountedRef.current) setResults(res)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setRunning(false)
      }
    },
    [onToast]
  )

  const toggleBroadcast = useCallback(() => {
    if (sessions.length < 2) return
    setBroadcastEnabled((prev) => !prev)
  }, [sessions.length])

  const openBatch = useCallback((prefillCommand?: string) => {
    setInitialCommand(typeof prefillCommand === 'string' ? prefillCommand : '')
    setBatchOpen(true)
  }, [])

  return {
    batchOpen,
    initialCommand,
    openBatch,
    closeBatch: () => {
      setBatchOpen(false)
      setInitialCommand('')
    },
    broadcastEnabled,
    setBroadcastEnabled,
    toggleBroadcast,
    running,
    results,
    clearResults: () => setResults([]),
    runBatch,
  }
}
