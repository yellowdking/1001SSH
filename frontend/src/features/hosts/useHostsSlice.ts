import { useCallback, useState } from 'react'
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

  const resetServers = useCallback(() => {
    setServers([])
    setLatencies({})
    setProbingLatency(false)
  }, [])

  return {
    servers,
    setServers,
    latencies,
    probingLatency,
    probeServersLatency,
    reloadServers,
    resetServers,
  }
}
