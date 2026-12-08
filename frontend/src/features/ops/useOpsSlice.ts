import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  DockerAction,
  DockerContainerItem,
  ListeningPortItem,
  OpsSection,
  OpsSnapshot,
} from '../../types'
import { api } from '../../wailsApi'
import { copyToClipboard, errMsg } from '../../shared/utils/errors'

export type OpsTab = 'ports' | 'processes' | 'containers' | 'setip' | 'proxy'

export const EMPTY_OPS_SNAPSHOT: OpsSnapshot = {
  ports: [],
  processes: [],
  containers: [],
  dockerAvailable: false,
  collectedAt: '',
}

export function formatPortProcess(p: ListeningPortItem): string {
  if (p.process && p.pid > 0) return `${p.process} (${p.pid})`
  if (p.process) return p.process
  if (p.pid > 0) return String(p.pid)
  return '-'
}

export function isContainerRunning(c: DockerContainerItem): boolean {
  if ((c.state || '').toLowerCase() === 'running') return true
  return /^up\b/i.test((c.status || '').trim())
}

export interface OpsDeps {
  inspect: (sessionId: string, section?: OpsSection) => Promise<OpsSnapshot>
  killProcess: (sessionId: string, pid: number, force?: boolean) => Promise<void>
  dockerAction: (sessionId: string, containerId: string, action: DockerAction) => Promise<void>
  dockerLogs: (sessionId: string, containerId: string, tail?: number) => Promise<string>
  dockerProxyPullImage?: (sessionId: string, image: string) => Promise<void>
}

export function createOpsActions(deps: OpsDeps) {
  const inspect = async (sessionId: string, section: OpsSection = 'all'): Promise<OpsSnapshot> => {
    const snap = await deps.inspect(sessionId, section)
    return {
      ports: snap?.ports || [],
      processes: snap?.processes || [],
      containers: snap?.containers || [],
      dockerAvailable: Boolean(snap?.dockerAvailable),
      collectedAt: snap?.collectedAt || '',
    }
  }
  return {
    inspect,
    killAndRefresh: async (sessionId: string, pid: number, force = false): Promise<OpsSnapshot> => {
      await deps.killProcess(sessionId, pid, force)
      return inspect(sessionId, 'all')
    },
    dockerActionAndRefresh: async (
      sessionId: string,
      containerId: string,
      action: DockerAction
    ): Promise<OpsSnapshot> => {
      await deps.dockerAction(sessionId, containerId, action)
      return inspect(sessionId, 'all')
    },
    fetchLogs: async (sessionId: string, containerId: string, tail = 120): Promise<string> => {
      return (await deps.dockerLogs(sessionId, containerId, tail)) || ''
    },
    proxyPullImageAndRefresh: async (sessionId: string, image: string): Promise<OpsSnapshot> => {
      if (deps.dockerProxyPullImage) {
        await deps.dockerProxyPullImage(sessionId, image)
      }
      return inspect(sessionId, 'all')
    },
  }
}

const defaultDeps: OpsDeps = {
  inspect: (sid, section = 'all') => api.opsInspect(sid, section),
  killProcess: (sid, pid, force = false) => api.opsKillProcess(sid, pid, force),
  dockerAction: (sid, cid, action) => api.opsDockerAction(sid, cid, action),
  dockerLogs: (sid, cid, tail = 120) => api.opsDockerLogs(sid, cid, tail),
  dockerProxyPullImage: (sid, image) => api.dockerProxyPullImage(sid, image),
}

export function useOpsSlice(
  open: boolean,
  sessionId: string | null,
  onToast: (msg: string, type?: 'info' | 'error') => void,
  initialTab: OpsTab = 'ports'
) {
  const [tab, setTab] = useState<OpsTab>(initialTab)
  const [snapshot, setSnapshot] = useState<OpsSnapshot>(EMPTY_OPS_SNAPSHOT)
  const [loading, setLoading] = useState(false)
  const [busyKey, setBusyKey] = useState<string | null>(null)
  const [logModal, setLogModal] = useState<{ id: string; name: string; logs: string } | null>(null)
  const [logsLoading, setLogsLoading] = useState(false)
  const mountedRef = useRef(true)
  const actionsRef = useRef(createOpsActions(defaultDeps))

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const refresh = useCallback(async () => {
    if (!sessionId) return
    setLoading(true)
    try {
      const snap = await actionsRef.current.inspect(sessionId, 'all')
      if (mountedRef.current) setSnapshot(snap)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setLoading(false)
    }
  }, [sessionId, onToast])

  useEffect(() => {
    if (open) {
      setTab(initialTab)
    }
  }, [open, initialTab])

  useEffect(() => {
    if (!open || !sessionId) {
      setLogModal(null)
      return
    }
    void refresh()
  }, [open, sessionId, refresh])

  const killProcess = useCallback(
    async (pid: number, force = false) => {
      if (!sessionId) return
      setBusyKey(`pid:${pid}`)
      try {
        const snap = await actionsRef.current.killAndRefresh(sessionId, pid, force)
        if (mountedRef.current) setSnapshot(snap)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyKey(null)
      }
    },
    [sessionId, onToast]
  )

  const runDockerAction = useCallback(
    async (containerId: string, action: DockerAction) => {
      if (!sessionId) return
      setBusyKey(`docker:${containerId}`)
      try {
        const snap = await actionsRef.current.dockerActionAndRefresh(sessionId, containerId, action)
        if (mountedRef.current) setSnapshot(snap)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyKey(null)
      }
    },
    [sessionId, onToast]
  )

  const runDockerProxyPull = useCallback(
    async (image: string, keySuffix?: string) => {
      const cleanImg = image.trim()
      if (!sessionId || !cleanImg) return
      setBusyKey(keySuffix ? `pull:${keySuffix}` : `pull:${cleanImg}`)
      try {
        const snap = await actionsRef.current.proxyPullImageAndRefresh(sessionId, cleanImg)
        if (mountedRef.current) {
          setSnapshot(snap)
          onToast('镜像已导入')
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyKey(null)
      }
    },
    [sessionId, onToast]
  )

  const openLogs = useCallback(
    async (c: DockerContainerItem) => {
      if (!sessionId) return
      setLogModal({ id: c.id, name: c.name || c.id, logs: '' })
      setLogsLoading(true)
      try {
        const logs = await actionsRef.current.fetchLogs(sessionId, c.id, 120)
        if (mountedRef.current) {
          setLogModal((prev) => (prev && prev.id === c.id ? { ...prev, logs } : prev))
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setLogsLoading(false)
      }
    },
    [sessionId, onToast]
  )

  const refreshLogs = useCallback(async () => {
    if (!sessionId || !logModal?.id) return
    const cid = logModal.id
    setLogsLoading(true)
    try {
      const logs = await actionsRef.current.fetchLogs(sessionId, cid, 120)
      if (mountedRef.current) {
        setLogModal((prev) => (prev && prev.id === cid ? { ...prev, logs } : prev))
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setLogsLoading(false)
    }
  }, [sessionId, logModal?.id, onToast])

  const copyLogs = useCallback(async () => {
    if (!logModal?.logs) return
    await copyToClipboard(logModal.logs)
    onToast('已复制')
  }, [logModal, onToast])

  return {
    tab,
    setTab,
    snapshot,
    loading,
    busyKey,
    logModal,
    logsLoading,
    closeLogs: () => setLogModal(null),
    refresh,
    killProcess,
    runDockerAction,
    runDockerProxyPull,
    openLogs,
    refreshLogs,
    copyLogs,
  }
}
