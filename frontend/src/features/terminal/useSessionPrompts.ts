import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type {
  ComposeUpdateProgressEvent,
  ComposeUpdatePrompt,
  DockerUpdateSummary,
  ServerHealthReport,
  SetipSyncPromptEvent,
} from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { subscribeOsc7Cwd } from './terminalStream'

export function formatSetipSyncPromptLabel(prompt: SetipSyncPromptEvent | null | undefined): string {
  if (!prompt) return '区域限制名单可更新'
  if (prompt.needsScriptUpgrade) {
    const ver = (prompt.localScriptVersion || '').trim().replace(/^v/i, '')
    return ver ? `区域限制可更新 v${ver}` : '区域限制可更新'
  }
  return '区域限制名单可更新'
}

export function normalizePosixDir(raw?: string, fallbackHome = '/'): string {
  const s = (raw || '').trim().replace(/\\/g, '/')
  if (!s || s === '~') {
    const h = (fallbackHome || '/').trim().replace(/\\/g, '/')
    if (!h || h === '/') return '/'
    return (h.startsWith('/') ? h : `/${h}`).replace(/\/+$/, '') || '/'
  }
  const withSlash = s.startsWith('/') ? s : `/${s}`
  const parts = withSlash.split('/')
  const stack: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') stack.pop()
    else stack.push(part)
  }
  return '/' + stack.join('/')
}

export function composePromptKey(sessionId: string, dir: string): string {
  return `${sessionId}|${normalizePosixDir(dir)}`
}

export function shouldShowComposePrompt(
  prompt: ComposeUpdatePrompt | null | undefined,
  sessionId: string,
  currentCwd: string,
  dismissedDirs: ReadonlySet<string>
): boolean {
  if (!prompt || !sessionId || prompt.sessionId !== sessionId) return false
  if (!Array.isArray(prompt.images) || prompt.images.length === 0) return false
  const normPromptDir = normalizePosixDir(prompt.dir)
  const normCurDir = normalizePosixDir(currentCwd)
  if (normPromptDir !== normCurDir) return false
  if (dismissedDirs.has(composePromptKey(sessionId, normPromptDir))) return false
  return true
}

export function formatComposePromptSummary(prompt: ComposeUpdatePrompt): {
  primaryImage: string
  extraCount: number
} {
  const imgs = prompt.images || []
  if (imgs.length === 0) return { primaryImage: '', extraCount: 0 }
  return {
    primaryImage: imgs[0].image,
    extraCount: Math.max(0, imgs.length - 1),
  }
}

interface UseSessionPromptsOptions {
  sessionId: string
  serverId: string
  homeDir: string
  status: string
  onToast?: (msg: string, type?: 'info' | 'warning' | 'error') => void
}

export function useSessionPrompts({
  sessionId,
  serverId,
  homeDir,
  status,
  onToast,
}: UseSessionPromptsOptions) {
  const [currentCwd, setCurrentCwd] = useState(() => normalizePosixDir(homeDir, homeDir))
  const [composePrompt, setComposePrompt] = useState<ComposeUpdatePrompt | null>(null)
  const [dismissedDirs, setDismissedDirs] = useState<Set<string>>(() => new Set())
  const [composeProgress, setComposeProgress] = useState<ComposeUpdateProgressEvent | null>(null)
  const [setipPrompt, setSetipPrompt] = useState<SetipSyncPromptEvent | null>(null)
  const [setipSyncing, setSetipSyncing] = useState(false)

  const mountedRef = useRef(true)
  const clearProgressTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const lastPullMessageRef = useRef('')
  const lastPullWarningRef = useRef('')
  const toastRef = useRef(onToast)
  toastRef.current = onToast

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (clearProgressTimerRef.current) {
        clearTimeout(clearProgressTimerRef.current)
      }
    }
  }, [])

  useEffect(() => {
    if (homeDir) {
      setCurrentCwd((prev) => (prev === '/' ? normalizePosixDir(homeDir, homeDir) : prev))
    }
  }, [homeDir])

  useEffect(() => {
    if (status !== 'connected' || !sessionId) {
      setComposePrompt(null)
      setComposeProgress(null)
      setSetipPrompt(null)
      return
    }
    let cancelled = false
    void api
      .getSessionCwd(sessionId)
      .then((cwd) => {
        if (!cancelled && mountedRef.current && cwd && cwd.trim()) {
          setCurrentCwd(normalizePosixDir(cwd, homeDir))
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [status, sessionId, homeDir])

  useEffect(() => {
    if (!sessionId) return

    const unsubCwd = api.onEvent<{ sessionId?: string; cwd?: string; path?: string }>('session:cwd', (ev) => {
      if (ev?.sessionId !== sessionId) return
      const raw = (ev.cwd || ev.path || '').trim()
      if (raw) {
        setCurrentCwd(normalizePosixDir(raw, homeDir))
      }
    })

    const unsubOsc7 = subscribeOsc7Cwd((ev) => {
      if (ev.sessionId !== sessionId) return
      if (ev.path) {
        setCurrentCwd(normalizePosixDir(ev.path, homeDir))
      }
    })

    const unsubAvail = api.onEvent<ComposeUpdatePrompt>('compose:update-available', (ev) => {
      if (!ev || ev.sessionId !== sessionId || !Array.isArray(ev.images) || ev.images.length === 0) return
      const normDir = normalizePosixDir(ev.dir, homeDir)
      setCurrentCwd((prev) => (prev === '/' && normDir !== '/' ? normDir : prev))
      setComposePrompt({ ...ev, dir: normDir })
    })

    const unsubCleared = api.onEvent<{ sessionId?: string; dir?: string; path?: string }>('compose:update-cleared', (ev) => {
      if (ev?.sessionId !== sessionId) return
      const clearedDir = (ev.dir || ev.path || '').trim()
      setComposePrompt((prev) => {
        if (!prev) return null
        if (!clearedDir) return null
        return normalizePosixDir(prev.dir) === normalizePosixDir(clearedDir) ? null : prev
      })
    })

    const unsubProg = api.onEvent<ComposeUpdateProgressEvent>('compose:update-progress', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      if (clearProgressTimerRef.current) {
        clearTimeout(clearProgressTimerRef.current)
        clearProgressTimerRef.current = null
      }
      if (ev.done) {
        if (ev.error) {
          toastRef.current?.(ev.error, 'error')
        } else {
          if (ev.message) lastPullMessageRef.current = ev.message
          if (ev.warning) lastPullWarningRef.current = ev.warning
        }
        setComposeProgress(ev)
        clearProgressTimerRef.current = setTimeout(() => {
          clearProgressTimerRef.current = null
          if (mountedRef.current) {
            setComposeProgress((cur) => (cur?.done ? null : cur))
          }
        }, 1200)
      } else {
        setComposeProgress(ev)
      }
    })

    const unsubSetip = api.onEvent<SetipSyncPromptEvent>('setip:sync-prompt', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      if (ev.needsListRefresh || ev.needsScriptUpgrade) {
        setSetipPrompt(ev)
      } else {
        setSetipPrompt(null)
      }
    })

    return () => {
      unsubCwd()
      unsubOsc7()
      unsubAvail()
      unsubCleared()
      unsubProg()
      unsubSetip()
    }
  }, [sessionId, homeDir])

  const [dockerUpdate, setDockerUpdate] = useState<DockerUpdateSummary | null>(null)
  const [dockerUpdatingImage, setDockerUpdatingImage] = useState('')
  const [healthReport, setHealthReport] = useState<ServerHealthReport | null>(null)
  const dockerDismissTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)

  useEffect(() => {
    setDockerUpdate(null)
    setDockerUpdatingImage('')
    setHealthReport(null)
    if (dockerDismissTimerRef.current) {
      clearTimeout(dockerDismissTimerRef.current)
      dockerDismissTimerRef.current = null
    }
    if (!sessionId) return

    const unsubHealth = api.onEvent<ServerHealthReport>('ops:health-report', (ev) => {
      if (!ev || ev.sessionId !== sessionId || !ev.supported) return
      setHealthReport(ev)
    })

    const unsubDocker = api.onEvent<DockerUpdateSummary>('docker:update-summary', (ev) => {
      if (!ev || ev.sessionId !== sessionId) return
      if (dockerDismissTimerRef.current) {
        clearTimeout(dockerDismissTimerRef.current)
        dockerDismissTimerRef.current = null
      }
      setDockerUpdate(ev)
      const outdated = (ev.items || []).some((it) => it.hasUpdate || it.localTagNewer)
      if (ev.updatableCount === 0 && !outdated) {
        dockerDismissTimerRef.current = setTimeout(() => {
          dockerDismissTimerRef.current = null
          if (mountedRef.current) {
            setDockerUpdate(null)
          }
        }, 6000)
      }
    })

    return () => {
      unsubHealth()
      unsubDocker()
      if (dockerDismissTimerRef.current) {
        clearTimeout(dockerDismissTimerRef.current)
        dockerDismissTimerRef.current = null
      }
    }
  }, [sessionId])

  const activeComposePrompt = useMemo(
    () => (shouldShowComposePrompt(composePrompt, sessionId, currentCwd, dismissedDirs) ? composePrompt : null),
    [composePrompt, sessionId, currentCwd, dismissedDirs]
  )

  const dismissComposePrompt = useCallback(() => {
    if (!composePrompt) return
    const key = composePromptKey(sessionId, composePrompt.dir)
    setDismissedDirs((prev) => {
      const next = new Set(prev)
      next.add(key)
      return next
    })
  }, [composePrompt, sessionId])

  const runComposeUpdate = useCallback(
    async (mode: 'direct' | 'proxy') => {
      const target = activeComposePrompt || composePrompt
      if (!target || !sessionId) return
      const images = (target.images || []).map((it) => it.image).filter(Boolean)
      setComposeProgress({
        sessionId,
        dir: target.dir,
        mode,
        stage: 'pull',
        percent: 5,
        message: mode === 'proxy' ? '代理拉取中...' : '直接更新中...',
        done: false,
      })
      lastPullWarningRef.current = ''
      try {
        await api.composeRunUpdate(sessionId, target.dir, mode, images)
        if (mountedRef.current) {
          setComposePrompt(null)
          if (lastPullWarningRef.current) {
            toastRef.current?.(lastPullWarningRef.current, 'warning')
          } else {
            toastRef.current?.('更新完成')
          }
        }
      } catch (err) {
        if (mountedRef.current) {
          setComposeProgress(null)
          toastRef.current?.(errMsg(err), 'error')
        }
      }
    },
    [activeComposePrompt, composePrompt, sessionId]
  )

  const dismissSetipPrompt = useCallback(() => {
    setSetipPrompt(null)
  }, [])

  const syncAndPushSetipLists = useCallback(async () => {
    if (!sessionId || setipSyncing) return
    setSetipSyncing(true)
    try {
      await api.setipPushLists(sessionId, serverId)
      if (mountedRef.current) {
        setSetipPrompt(null)
        toastRef.current?.('已更新并推送')
      }
    } catch (err) {
      if (mountedRef.current) {
        toastRef.current?.(errMsg(err), 'error')
      }
    } finally {
      if (mountedRef.current) {
        setSetipSyncing(false)
      }
    }
  }, [sessionId, serverId, setipSyncing])

  const dismissDockerUpdate = useCallback(() => {
    if (dockerDismissTimerRef.current) {
      clearTimeout(dockerDismissTimerRef.current)
      dockerDismissTimerRef.current = null
    }
    setDockerUpdate(null)
  }, [])

  const updateDockerImage = useCallback(
    async (image: string, mode: 'direct' | 'proxy' = 'proxy', composeDir = '') => {
      const cleanImg = image.trim()
      const cleanDir = composeDir.trim()
      if (!sessionId || (!cleanImg && !cleanDir) || dockerUpdatingImage) return
      setDockerUpdatingImage(cleanDir ? `compose:${cleanDir}` : cleanImg)
      lastPullMessageRef.current = ''
      lastPullWarningRef.current = ''
      try {
        if (cleanDir) {
          await api.composeRunUpdate(sessionId, cleanDir, mode, [])
        } else if (mode === 'direct') {
          await api.dockerDirectPullImage(sessionId, cleanImg)
        } else {
          await api.dockerProxyPullImage(sessionId, cleanImg)
        }
        const nextSummary = await api.checkDockerContainersUpdates(sessionId)
        if (mountedRef.current) {
          setDockerUpdate(nextSummary)
          if (lastPullWarningRef.current) {
            toastRef.current?.(lastPullWarningRef.current, 'warning')
          } else {
            toastRef.current?.(lastPullMessageRef.current || (cleanDir ? '更新完成' : '镜像已更新'))
          }
          const outdated = (nextSummary?.items || []).some((it) => it.hasUpdate || it.localTagNewer)
          if (nextSummary && nextSummary.dockerAvailable && nextSummary.totalChecked > 0 && nextSummary.updatableCount === 0 && !outdated) {
            if (dockerDismissTimerRef.current) clearTimeout(dockerDismissTimerRef.current)
            dockerDismissTimerRef.current = setTimeout(() => {
              dockerDismissTimerRef.current = null
              if (mountedRef.current) setDockerUpdate(null)
            }, 6000)
          }
        }
      } catch (err) {
        if (mountedRef.current) {
          toastRef.current?.(errMsg(err), 'error')
        }
      } finally {
        if (mountedRef.current) {
          setDockerUpdatingImage('')
        }
      }
    },
    [sessionId, dockerUpdatingImage]
  )

  return {
    currentCwd,
    activeComposePrompt,
    composeProgress,
    setipPrompt,
    setipSyncing,
    dockerUpdate,
    dockerUpdatingImage,
    healthReport,
    dismissComposePrompt,
    runComposeUpdate,
    dismissSetipPrompt,
    syncAndPushSetipLists,
    dismissDockerUpdate,
    updateDockerImage,
  }
}
