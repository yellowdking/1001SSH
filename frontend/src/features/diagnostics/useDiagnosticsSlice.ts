import { useCallback, useEffect, useRef, useState } from 'react'
import type { DiagnosticEntry, DiagnosticSummary } from '../../types'
import { api } from '../../wailsApi'
import { copyToClipboard, errMsg } from '../../shared/utils/errors'

export const DIAGNOSTICS_LIMIT = 50

export const EMPTY_DIAGNOSTICS: DiagnosticSummary = { totalRecorded: 0, errorCount: 0, entries: [] }

export function formatDiagnosticBadge(s: DiagnosticSummary): string {
  return `记录 ${s.totalRecorded} · 异常 ${s.errorCount}`
}

export function formatDiagnosticLine(e: DiagnosticEntry): string {
  const base = `[${e.code}] ${e.domain}/${e.stage} (${e.durationMs}ms)`
  const detail = (e.detail || '').trim()
  return detail ? `${base} · ${detail}` : base
}

export function recentDiagnostics(s: DiagnosticSummary, max = 20): DiagnosticEntry[] {
  const list = s.entries || []
  return list.slice(-max).reverse()
}

export interface DiagnosticsDeps {
  get: (limit: number) => Promise<DiagnosticSummary>
  exportText: (limit: number) => Promise<string>
  clear: () => Promise<void>
  copy: (text: string) => Promise<void>
}

export interface DiagnosticsActions {
  refresh: () => Promise<DiagnosticSummary>
  copy: () => Promise<void>
  clear: () => Promise<DiagnosticSummary>
}

export function createDiagnosticsActions(deps: DiagnosticsDeps, limit = DIAGNOSTICS_LIMIT): DiagnosticsActions {
  const refresh = async () => (await deps.get(limit)) || EMPTY_DIAGNOSTICS
  return {
    refresh,
    copy: async () => {
      await deps.copy(await deps.exportText(limit))
    },
    clear: async () => {
      await deps.clear()
      return refresh()
    },
  }
}

const defaultDeps: DiagnosticsDeps = {
  get: (limit) => api.getDiagnostics(limit),
  exportText: (limit) => api.exportDiagnostics(limit),
  clear: () => api.clearDiagnostics(),
  copy: async (text) => {
    await copyToClipboard(text)
  },
}

export function useDiagnosticsSlice(onToast: (text: string, type?: 'info' | 'error') => void) {
  const [summary, setSummary] = useState<DiagnosticSummary>(EMPTY_DIAGNOSTICS)
  const [busy, setBusy] = useState(false)
  const mountedRef = useRef(true)
  const actionsRef = useRef(createDiagnosticsActions(defaultDeps))

  const run = useCallback(
    async <T,>(fn: () => Promise<T>, done?: (v: T) => void, okText?: string) => {
      setBusy(true)
      try {
        const v = await fn()
        if (!mountedRef.current) return
        done?.(v)
        if (okText) onToast(okText)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusy(false)
      }
    },
    [onToast]
  )

  const refresh = useCallback(() => run(actionsRef.current.refresh, setSummary), [run])
  const copy = useCallback(() => run(actionsRef.current.copy, undefined, '已复制'), [run])
  const clear = useCallback(() => run(actionsRef.current.clear, setSummary), [run])

  useEffect(() => {
    mountedRef.current = true
    void refresh()
    return () => {
      mountedRef.current = false
    }
  }, [refresh])

  return { summary, busy, refresh, copy, clear }
}
