import { describe, expect, it, vi } from 'vitest'
import type { DiagnosticEntry, DiagnosticSummary } from '../../types'
import {
  createDiagnosticsActions,
  formatDiagnosticBadge,
  formatDiagnosticLine,
  recentDiagnostics,
} from './useDiagnosticsSlice'

function entry(seq: number, code = 'OK'): DiagnosticEntry {
  return { seq, timestamp: '', level: code === 'OK' ? 'info' : 'error', domain: 'ssh', stage: 'connect', code, durationMs: 12, source: '', detail: '' }
}

const summary: DiagnosticSummary = { totalRecorded: 3, errorCount: 1, entries: [entry(1), entry(2, 'E_AUTH'), entry(3)] }

describe('diagnostics slice', () => {
  it('formats badge and lines minimally including detail when present', () => {
    expect(formatDiagnosticBadge(summary)).toBe('记录 3 · 异常 1')
    expect(formatDiagnosticLine(entry(2, 'E_AUTH'))).toBe('[E_AUTH] ssh/connect (12ms)')
    expect(formatDiagnosticLine({ ...entry(2, 'E_AUTH'), detail: 'auth failed' })).toBe('[E_AUTH] ssh/connect (12ms) · auth failed')
  })

  it('lists newest first and caps length', () => {
    expect(recentDiagnostics(summary).map((e) => e.seq)).toEqual([3, 2, 1])
    expect(recentDiagnostics(summary, 2).map((e) => e.seq)).toEqual([3, 2])
  })

  it('refresh, copy and clear call the backend', async () => {
    const empty: DiagnosticSummary = { totalRecorded: 0, errorCount: 0, entries: [] }
    const get = vi.fn().mockResolvedValueOnce(summary).mockResolvedValueOnce(empty)
    const exportText = vi.fn().mockResolvedValue('dump')
    const clear = vi.fn().mockResolvedValue(undefined)
    const copy = vi.fn().mockResolvedValue(undefined)
    const a = createDiagnosticsActions({ get, exportText, clear, copy }, 10)
    expect(await a.refresh()).toBe(summary)
    expect(get).toHaveBeenCalledWith(10)
    await a.copy()
    expect(exportText).toHaveBeenCalledWith(10)
    expect(copy).toHaveBeenCalledWith('dump')
    expect(await a.clear()).toBe(empty)
    expect(clear).toHaveBeenCalledTimes(1)
  })
})
