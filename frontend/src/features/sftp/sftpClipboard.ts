import { useSyncExternalStore } from 'react'
import type { SessionInfo, SFTPFileEntry, SFTPPeerTransferRequest } from '../../types'

export type SftpClipboardMode = 'copy' | 'cut'

export interface SftpClipboardItem {
  name: string
  path: string
  isDir: boolean
}

export interface SftpClipboardState {
  mode: SftpClipboardMode
  srcSessionId: string
  srcServerId: string
  srcServerName: string
  items: SftpClipboardItem[]
}

let currentClipboard: SftpClipboardState | null = null
const listeners = new Set<() => void>()

function emitChange() {
  for (const listener of listeners) {
    listener()
  }
}

export function getSftpClipboard(): SftpClipboardState | null {
  return currentClipboard
}

export function setSftpClipboard(next: SftpClipboardState | null): void {
  currentClipboard = next
  emitChange()
}

export function clearSftpClipboard(): void {
  if (currentClipboard === null) return
  currentClipboard = null
  emitChange()
}

export function clearSftpClipboardIfMatches(expected: SftpClipboardState): void {
  if (currentClipboard === expected) {
    currentClipboard = null
    emitChange()
  }
}

export function subscribeSftpClipboard(listener: () => void): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

export function useSftpClipboard(): SftpClipboardState | null {
  return useSyncExternalStore(subscribeSftpClipboard, getSftpClipboard, getSftpClipboard)
}

function normPosix(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed || trimmed === '/') return '/'
  const cleaned = trimmed.replace(/\/+$/, '') || '/'
  return cleaned.startsWith('/') ? cleaned : '/' + cleaned
}

function joinPosix(dir: string, name: string): string {
  const d = normPosix(dir)
  return d === '/' ? `/${name}` : `${d}/${name}`
}

export function isSameSftpServer(
  clipboard: SftpClipboardState,
  dstSession: Pick<SessionInfo, 'sessionId' | 'serverId'>
): boolean {
  if (clipboard.srcSessionId && clipboard.srcSessionId === dstSession.sessionId) return true
  if (clipboard.srcServerId && clipboard.srcServerId === dstSession.serverId) return true
  return false
}

export function checkPasteSelfConflict(
  clipboard: SftpClipboardState,
  dstSession: Pick<SessionInfo, 'sessionId' | 'serverId'>,
  dstDir: string
): string | null {
  if (!isSameSftpServer(clipboard, dstSession)) return null
  const normDstDir = normPosix(dstDir)
  for (const item of clipboard.items) {
    const sp = normPosix(item.path)
    const dp = joinPosix(normDstDir, item.name)
    if (sp === dp) {
      return '源路径与目标目录相同'
    }
    if (dp.startsWith(sp + '/')) {
      return '不能将目录粘贴到其自身内部'
    }
  }
  return null
}

export function findPasteNameConflicts(
  items: SftpClipboardItem[],
  targetEntries: Pick<SFTPFileEntry, 'name'>[]
): string[] {
  const existing = new Set(targetEntries.map((e) => e.name))
  return items.map((i) => i.name).filter((name) => existing.has(name))
}

export function buildPasteTransferRequest(
  clipboard: SftpClipboardState,
  dstSession: Pick<SessionInfo, 'sessionId' | 'serverId'>,
  dstDir: string
): SFTPPeerTransferRequest {
  return {
    srcSessionId: clipboard.srcSessionId,
    srcServerId: clipboard.srcServerId || undefined,
    srcPaths: clipboard.items.map((i) => i.path),
    dstSessionId: dstSession.sessionId,
    dstServerId: dstSession.serverId || undefined,
    dstDir: normPosix(dstDir),
    deleteSource: clipboard.mode === 'cut' ? true : undefined,
  }
}
