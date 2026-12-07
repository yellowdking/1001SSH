import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { TunnelMode, TunnelRule, TunnelStatus, TunnelView } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

export function makeDefaultTunnelRule(defaultServerId = ''): TunnelRule {
  return {
    id: '',
    serverId: defaultServerId,
    name: '',
    mode: 'local',
    bindHost: '127.0.0.1',
    listenPort: 8080,
    targetHost: '127.0.0.1',
    targetPort: 80,
    autoStart: false,
  }
}

export function ruleFromTunnelView(t: TunnelView): TunnelRule {
  return {
    id: t.id,
    serverId: t.serverId,
    name: t.name,
    mode: t.mode,
    bindHost: t.bindHost || '127.0.0.1',
    listenPort: t.listenPort,
    targetHost: t.targetHost || '127.0.0.1',
    targetPort: t.targetPort || 80,
    autoStart: Boolean(t.autoStart),
    createdAt: t.createdAt,
    updatedAt: t.updatedAt,
  }
}

export function formatTunnelModeLabel(mode: TunnelMode): string {
  if (mode === 'remote') return '远程'
  if (mode === 'dynamic') return '动态'
  return '本地'
}

export function formatTunnelStatusLabel(status: TunnelStatus): string {
  if (status === 'running') return '运行中'
  if (status === 'error') return '异常'
  return '已停止'
}

export function formatTunnelRoute(t: Pick<TunnelView, 'mode' | 'listenAddr' | 'targetAddr'>): string {
  if (t.mode === 'dynamic') return `SOCKS5 ${t.listenAddr}`
  return `${t.listenAddr} → ${t.targetAddr}`
}

export function upsertTunnelView(list: TunnelView[], incoming: TunnelView): TunnelView[] {
  const idx = list.findIndex((item) => item.id === incoming.id)
  if (idx === -1) return [...list, incoming]
  const next = [...list]
  next[idx] = incoming
  return next
}

export function filterTunnelsByServer(list: TunnelView[], serverId: string): TunnelView[] {
  if (!serverId) return list
  return list.filter((t) => t.serverId === serverId)
}

export function formatTunnelCopyAddr(t: Pick<TunnelView, 'mode' | 'listenAddr'>): string {
  const addr = (t.listenAddr || '').trim()
  if (!addr) return ''
  return t.mode === 'dynamic' ? `socks5://${addr}` : addr
}

export function countRunningTunnels(list: TunnelView[], serverId = ''): number {
  let n = 0
  for (const t of list || []) {
    if (t.status === 'running' && (!serverId || t.serverId === serverId)) n++
  }
  return n
}

export function validateTunnelDraft(rule: TunnelRule): string | null {
  if (!rule.serverId.trim()) return '请选择服务器'
  const minListenPort = rule.mode === 'remote' ? 1 : 0
  if (!Number.isInteger(rule.listenPort) || rule.listenPort < minListenPort || rule.listenPort > 65535) {
    return minListenPort === 0 ? '监听端口需在 0-65535 之间' : '监听端口需在 1-65535 之间'
  }
  if (rule.mode !== 'dynamic') {
    if (!rule.targetHost.trim()) return '请输入目标地址'
    if (!Number.isInteger(rule.targetPort) || rule.targetPort < 1 || rule.targetPort > 65535) {
      return '目标端口需在 1-65535 之间'
    }
  }
  return null
}

export interface TunnelsDeps {
  list: (serverId?: string) => Promise<TunnelView[]>
  save: (rule: TunnelRule) => Promise<TunnelView>
  remove: (id: string) => Promise<void>
  start: (id: string) => Promise<TunnelView>
  stop: (id: string) => Promise<void>
}

export function createTunnelsActions(deps: TunnelsDeps) {
  return {
    list: async (serverId = '') => (await deps.list(serverId)) || [],
    save: async (rule: TunnelRule) => {
      const normalized: TunnelRule =
        rule.mode === 'dynamic'
          ? { ...rule, bindHost: rule.bindHost.trim() || '127.0.0.1', targetHost: '', targetPort: 0 }
          : { ...rule, bindHost: rule.bindHost.trim() || '127.0.0.1', targetHost: rule.targetHost.trim() }
      return deps.save(normalized)
    },
    remove: async (id: string) => {
      await deps.remove(id)
    },
    toggleRun: async (tunnel: TunnelView): Promise<TunnelView> => {
      if (tunnel.status === 'running') {
        await deps.stop(tunnel.id)
        return { ...tunnel, status: 'stopped', activeConns: 0 }
      }
      return deps.start(tunnel.id)
    },
    toggleAutoStart: async (tunnel: TunnelView): Promise<TunnelView> => {
      return deps.save({ ...ruleFromTunnelView(tunnel), autoStart: !tunnel.autoStart })
    },
  }
}

const defaultDeps: TunnelsDeps = {
  list: (serverId = '') => api.listTunnels(serverId),
  save: (rule) => api.saveTunnel(rule),
  remove: (id) => api.deleteTunnel(id),
  start: (id) => api.startTunnel(id),
  stop: (id) => api.stopTunnel(id),
}

export function useTunnelsSlice(
  open: boolean,
  initialServerId: string,
  onToast: (msg: string, type?: 'info' | 'error') => void,
  externalTunnels?: TunnelView[],
  onExternalTunnelsChange?: (updater: TunnelView[] | ((prev: TunnelView[]) => TunnelView[])) => void
) {
  const [localTunnels, setLocalTunnels] = useState<TunnelView[]>([])
  const tunnels = externalTunnels ?? localTunnels
  const setTunnels = onExternalTunnelsChange ?? setLocalTunnels
  const [filterServerId, setFilterServerId] = useState(initialServerId)
  const [loading, setLoading] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)
  const mountedRef = useRef(true)
  const actionsRef = useRef(createTunnelsActions(defaultDeps))

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (open) setFilterServerId(initialServerId)
  }, [open, initialServerId])

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const list = await actionsRef.current.list('')
      if (mountedRef.current) setTunnels(list)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setLoading(false)
    }
  }, [onToast, setTunnels])

  useEffect(() => {
    if (!open) return
    void refresh()
    if (onExternalTunnelsChange) return
    return api.onEvent<TunnelView>('tunnel:status', (incoming) => {
      if (!mountedRef.current || !incoming?.id) return
      setTunnels((prev) => upsertTunnelView(prev, incoming))
    })
  }, [open, refresh, onExternalTunnelsChange, setTunnels])

  const visibleTunnels = useMemo(
    () => filterTunnelsByServer(tunnels, filterServerId),
    [tunnels, filterServerId]
  )

  const saveRule = useCallback(
    async (rule: TunnelRule): Promise<boolean> => {
      const vErr = validateTunnelDraft(rule)
      if (vErr) {
        onToast(vErr, 'error')
        return false
      }
      setBusyId(rule.id || '__new__')
      try {
        const saved = await actionsRef.current.save(rule)
        if (mountedRef.current) {
          setTunnels((prev) => upsertTunnelView(prev, saved))
        }
        return true
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
        return false
      } finally {
        if (mountedRef.current) setBusyId(null)
      }
    },
    [onToast, setTunnels]
  )

  const deleteRule = useCallback(
    async (id: string) => {
      setBusyId(id)
      try {
        await actionsRef.current.remove(id)
        if (mountedRef.current) {
          setTunnels((prev) => prev.filter((t) => t.id !== id))
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyId(null)
      }
    },
    [onToast, setTunnels]
  )

  const toggleRun = useCallback(
    async (tunnel: TunnelView) => {
      setBusyId(tunnel.id)
      try {
        const updated = await actionsRef.current.toggleRun(tunnel)
        if (mountedRef.current) {
          setTunnels((prev) => upsertTunnelView(prev, updated))
        }
      } catch (err) {
        if (mountedRef.current) {
          onToast(errMsg(err), 'error')
          void refresh()
        }
      } finally {
        if (mountedRef.current) setBusyId(null)
      }
    },
    [onToast, refresh, setTunnels]
  )

  const toggleAutoStart = useCallback(
    async (tunnel: TunnelView) => {
      setBusyId(tunnel.id)
      try {
        const updated = await actionsRef.current.toggleAutoStart(tunnel)
        if (mountedRef.current) {
          setTunnels((prev) => upsertTunnelView(prev, updated))
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyId(null)
      }
    },
    [onToast, setTunnels]
  )

  return {
    tunnels,
    visibleTunnels,
    filterServerId,
    setFilterServerId,
    loading,
    busyId,
    refresh,
    saveRule,
    deleteRule,
    toggleRun,
    toggleAutoStart,
  }
}
