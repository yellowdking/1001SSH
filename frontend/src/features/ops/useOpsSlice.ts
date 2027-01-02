import { useCallback, useEffect, useRef, useState } from 'react'
import type {
  ComposeUpdateProgressEvent,
  DockerAction,
  DockerContainerItem,
  DockerUpdateSummary,
  ListeningPortItem,
  OpsSection,
  OpsSnapshot,
} from '../../types'
import { api } from '../../wailsApi'
import { copyToClipboard, errMsg } from '../../shared/utils/errors'

export type OpsTab = 'health' | 'ports' | 'processes' | 'containers' | 'setip' | 'proxy'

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
  dockerDirectPullImage?: (sessionId: string, image: string) => Promise<void>
  composeRunUpdate?: (sessionId: string, dir: string, mode: 'direct' | 'proxy', images?: string[]) => Promise<void>
  checkDockerUpdates?: (sessionId: string) => Promise<DockerUpdateSummary>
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
    directPullImageAndRefresh: async (sessionId: string, image: string): Promise<OpsSnapshot> => {
      if (deps.dockerDirectPullImage) {
        await deps.dockerDirectPullImage(sessionId, image)
      }
      return inspect(sessionId, 'all')
    },
    composeUpdateAndRefresh: async (
      sessionId: string,
      dir: string,
      mode: 'direct' | 'proxy',
      images: string[] = []
    ): Promise<OpsSnapshot> => {
      if (deps.composeRunUpdate) {
        await deps.composeRunUpdate(sessionId, dir, mode, images)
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
  dockerDirectPullImage: (sid, image) => api.dockerDirectPullImage(sid, image),
  composeRunUpdate: (sid, dir, mode, images = []) => api.composeRunUpdate(sid, dir, mode, images),
  checkDockerUpdates: (sid) => api.checkDockerContainersUpdates(sid),
}

export function useOpsSlice(
  open: boolean,
  sessionId: string | null,
  onToast: (msg: string, type?: 'info' | 'warning' | 'error') => void,
  initialTab: OpsTab = 'ports'
) {
  const [tab, setTab] = useState<OpsTab>(initialTab)
  const [snapshot, setSnapshot] = useState<OpsSnapshot>(EMPTY_OPS_SNAPSHOT)
  const [loading, setLoading] = useState(false)
  const [busyKey, setBusyKey] = useState<string | null>(null)
  const [logModal, setLogModal] = useState<{ id: string; name: string; logs: string } | null>(null)
  const [logsLoading, setLogsLoading] = useState(false)
  const [dockerUpdates, setDockerUpdates] = useState<DockerUpdateSummary | null>(null)
  const [checkingUpdates, setCheckingUpdates] = useState(false)
  const [postUpdateWarning, setPostUpdateWarning] = useState('')
  const mountedRef = useRef(true)
  const tabRef = useRef<OpsTab>(tab)
  tabRef.current = tab
  const checkingUpdatesRef = useRef(false)
  const lastPullDoneMsgRef = useRef('')
  const lastPullWarningsRef = useRef<string[]>([])
  const actionsRef = useRef(createOpsActions(defaultDeps))

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    if (!open || !sessionId) return
    return api.onEvent<ComposeUpdateProgressEvent>('compose:update-progress', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      if (ev.done && !ev.error) {
        if (ev.message) {
          lastPullDoneMsgRef.current = ev.message
        }
        if (ev.warning && !lastPullWarningsRef.current.includes(ev.warning)) {
          lastPullWarningsRef.current.push(ev.warning)
        }
      }
    })
  }, [open, sessionId])

  const checkDockerUpdates = useCallback(
    async (force = false, silent = false) => {
      if (!sessionId || !defaultDeps.checkDockerUpdates) return
      if (checkingUpdatesRef.current && !force) return
      checkingUpdatesRef.current = true
      setCheckingUpdates(true)
      try {
        const res = await defaultDeps.checkDockerUpdates(sessionId)
        if (mountedRef.current) {
          setDockerUpdates(res)
        }
      } catch (err) {
        if (mountedRef.current && force && !silent) {
          onToast(errMsg(err), 'error')
        }
      } finally {
        checkingUpdatesRef.current = false
        if (mountedRef.current) {
          setCheckingUpdates(false)
        }
      }
    },
    [sessionId, onToast]
  )

  const refresh = useCallback(async () => {
    if (!sessionId) return
    setLoading(true)
    try {
      const snap = await actionsRef.current.inspect(sessionId, 'all')
      if (mountedRef.current) {
        setSnapshot(snap)
        if (tabRef.current === 'containers' && snap.dockerAvailable) {
          void checkDockerUpdates(true, false)
        }
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setLoading(false)
    }
  }, [sessionId, checkDockerUpdates, onToast])

  useEffect(() => {
    if (open) {
      setTab(initialTab)
      setDockerUpdates(null)
    }
  }, [open, initialTab])

  useEffect(() => {
    if (!open || !sessionId) {
      setLogModal(null)
      setDockerUpdates(null)
      setPostUpdateWarning('')
      return
    }
    void refresh()
  }, [open, sessionId, refresh])

  useEffect(() => {
    if (!open || !sessionId || tab !== 'containers' || !snapshot.dockerAvailable || dockerUpdates || checkingUpdatesRef.current) {
      return
    }
    void checkDockerUpdates(false)
  }, [open, sessionId, tab, snapshot.dockerAvailable, dockerUpdates, checkDockerUpdates])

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

  const runPullWithMode = useCallback(
    async (mode: 'direct' | 'proxy', image: string, keySuffix?: string, composeDir?: string) => {
      const cleanImg = image.trim()
      const cleanDir = (composeDir || '').trim()
      if (!sessionId || (!cleanImg && !cleanDir)) return
      const prefix = mode === 'direct' ? 'direct' : 'pull'
      const fallbackSuffix = cleanDir ? `compose:${cleanDir}` : cleanImg
      setBusyKey(keySuffix ? `${prefix}:${keySuffix}` : `${prefix}:${fallbackSuffix}`)
      lastPullDoneMsgRef.current = ''
      lastPullWarningsRef.current = []
      setPostUpdateWarning('')
      try {
        const snap = cleanDir
          ? await actionsRef.current.composeUpdateAndRefresh(sessionId, cleanDir, mode, [])
          : mode === 'direct'
            ? await actionsRef.current.directPullImageAndRefresh(sessionId, cleanImg)
            : await actionsRef.current.proxyPullImageAndRefresh(sessionId, cleanImg)
        if (mountedRef.current) {
          setSnapshot(snap)
          const warnText = lastPullWarningsRef.current.join('；')
          if (warnText) {
            setPostUpdateWarning(warnText)
            onToast(warnText, 'warning')
          } else {
            onToast(lastPullDoneMsgRef.current || '镜像已更新')
          }
          void checkDockerUpdates(true, true)
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyKey(null)
      }
    },
    [sessionId, checkDockerUpdates, onToast]
  )

  const runDockerProxyPull = useCallback(
    (image: string, keySuffix?: string, composeDir?: string) =>
      runPullWithMode('proxy', image, keySuffix, composeDir),
    [runPullWithMode]
  )

  const runDockerDirectPull = useCallback(
    (image: string, keySuffix?: string, composeDir?: string) =>
      runPullWithMode('direct', image, keySuffix, composeDir),
    [runPullWithMode]
  )

  const runUpdateAllDockerImages = useCallback(
    async (mode: 'direct' | 'proxy' = 'proxy') => {
      if (!sessionId || !dockerUpdates?.items?.length) return
      const composeDirs: string[] = []
      const seenDirs = new Set<string>()
      const standaloneImages: string[] = []
      const seenImages = new Set<string>()
      for (const item of dockerUpdates.items) {
        if (!item.hasUpdate && !item.localTagNewer) continue
        const dir = (item.composeDir || '').trim()
        if (dir) {
          if (!seenDirs.has(dir)) {
            seenDirs.add(dir)
            composeDirs.push(dir)
          }
          continue
        }
        const img = (item.image || '').trim()
        if (!img || seenImages.has(img)) continue
        seenImages.add(img)
        standaloneImages.push(img)
      }
      const totalTargets = composeDirs.length + standaloneImages.length
      if (totalTargets === 0) return

      setBusyKey(mode === 'direct' ? 'direct:all' : 'pull:all')
      lastPullWarningsRef.current = []
      setPostUpdateWarning('')
      try {
        let latestSnap: OpsSnapshot | null = null
        for (const dir of composeDirs) {
          latestSnap = await actionsRef.current.composeUpdateAndRefresh(sessionId, dir, mode, [])
        }
        for (const img of standaloneImages) {
          latestSnap =
            mode === 'direct'
              ? await actionsRef.current.directPullImageAndRefresh(sessionId, img)
              : await actionsRef.current.proxyPullImageAndRefresh(sessionId, img)
        }
        if (mountedRef.current) {
          if (latestSnap) setSnapshot(latestSnap)
          const warnText = lastPullWarningsRef.current.join('；')
          if (warnText) {
            setPostUpdateWarning(warnText)
            onToast(warnText, 'warning')
          } else {
            onToast(composeDirs.length > 0 && standaloneImages.length === 0 ? '更新完成' : `已更新 ${totalTargets} 项`)
          }
          void checkDockerUpdates(true, true)
        }
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusyKey(null)
      }
    },
    [sessionId, dockerUpdates, checkDockerUpdates, onToast]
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
    dockerUpdates,
    checkingUpdates,
    postUpdateWarning,
    dismissPostUpdateWarning: () => setPostUpdateWarning(''),
    closeLogs: () => setLogModal(null),
    refresh,
    checkDockerUpdates,
    killProcess,
    runDockerAction,
    runDockerDirectPull,
    runDockerProxyPull,
    runUpdateAllDockerImages,
    openLogs,
    refreshLogs,
    copyLogs,
  }
}
