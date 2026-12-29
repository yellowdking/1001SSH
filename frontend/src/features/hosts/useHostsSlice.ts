import { useCallback, useEffect, useState } from 'react'
import type { ServerLatencyResult, ServerView } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import type { SliceContext } from '../../shared/hooks/sliceContext'

export function toLatencyMap(results: ServerLatencyResult[]): Record<string, ServerLatencyResult> {
  const map: Record<string, ServerLatencyResult> = {}
  for (const r of results || []) {
    if (r?.serverId) map[r.serverId] = r
  }
  return map
}

export function formatLatencyBadge(r?: ServerLatencyResult): string {
  if (!r) return ''
  return r.reachable ? `${r.latencyMs}ms` : '超时'
}

export function useHostsSlice({ mountedRef, lockedRef, showToast }: SliceContext) {
  const [servers, setServers] = useState<ServerView[]>([])
  const [latencies, setLatencies] = useState<Record<string, ServerLatencyResult>>({})
  const [probingLatency, setProbingLatency] = useState(false)
  const [probingServerIds, setProbingServerIds] = useState<Set<string>>(() => new Set())

  useEffect(() => {
    const unsub = api.onEvent<{ serverId?: string; osId?: string }>('host:os', (ev) => {
      if (!mountedRef.current || lockedRef.current) return
      const sid = ev?.serverId?.trim()
      const osId = ev?.osId?.trim()
      if (!sid || !osId) return
      setServers((prev) => {
        let changed = false
        const next = prev.map((s) => {
          if (s.id === sid && s.detectedOs !== osId) {
            changed = true
            return { ...s, detectedOs: osId }
          }
          return s
        })
        return changed ? next : prev
      })
    })
    return unsub
  }, [mountedRef, lockedRef])

  const reloadServers = useCallback(async () => {
    try {
      const list = await api.listServers()
      if (!mountedRef.current || lockedRef.current) return
      setServers(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载服务器列表失败: ${errMsg(err)}`, 'error')
    }
  }, [mountedRef, lockedRef, showToast])

  const probeServersLatency = useCallback(async () => {
    if (lockedRef.current) return
    setProbingLatency(true)
    try {
      const res = await api.probeServersLatency([])
      if (!mountedRef.current || lockedRef.current) return
      setLatencies(toLatencyMap(res || []))
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setProbingLatency(false)
    }
  }, [mountedRef, lockedRef, showToast])

  const probeSingleServerLatency = useCallback(async (serverId: string) => {
    if (lockedRef.current || !serverId) return
    setProbingServerIds((prev) => {
      const next = new Set(prev)
      next.add(serverId)
      return next
    })
    try {
      const res = await api.probeServersLatency([serverId])
      if (!mountedRef.current || lockedRef.current) return
      const mapped = toLatencyMap(res || [])
      if (mapped[serverId]) {
        setLatencies((prev) => ({ ...prev, [serverId]: mapped[serverId] }))
      }
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) {
        setProbingServerIds((prev) => {
          if (!prev.has(serverId)) return prev
          const next = new Set(prev)
          next.delete(serverId)
          return next
        })
      }
    }
  }, [mountedRef, lockedRef, showToast])

  const resetServers = useCallback(() => {
    setServers([])
    setLatencies({})
    setProbingLatency(false)
    setProbingServerIds(new Set())
  }, [])

  return {
    servers,
    setServers,
    latencies,
    probingLatency,
    probingServerIds,
    probeServersLatency,
    probeSingleServerLatency,
    reloadServers,
    resetServers,
  }
}
