import React, { useEffect, useMemo, useState } from 'react'
import { ArrowRightLeft, Loader2, X } from 'lucide-react'
import type { ServerView, SessionInfo, SFTPFileEntry, SFTPPeerTransferRequest } from '../../types'
import { ModalShell } from '../../shared/ModalShell'

export function filterPeerTargetServers(servers: ServerView[], currentServerId: string): ServerView[] {
  return servers.filter((s) => s.id !== currentServerId)
}

export function buildPeerTransferRequest(
  srcSessionId: string,
  srcPaths: string[],
  dstServerId: string,
  dstDir: string,
  sessions: SessionInfo[]
): SFTPPeerTransferRequest {
  const cleanDir = dstDir.trim() || '/tmp'
  const readySession = sessions.find(
    (s) =>
      s.sessionId !== srcSessionId &&
      s.serverId === dstServerId &&
      s.status === 'connected' &&
      s.sftpReady
  )
  return {
    srcSessionId,
    srcPaths,
    dstServerId,
    dstSessionId: readySession?.sessionId,
    dstDir: cleanDir,
  }
}

interface Props {
  open: boolean
  entry: SFTPFileEntry | null
  currentServerId: string
  servers: ServerView[]
  transferring: boolean
  onClose: () => void
  onSubmit: (dstServerId: string, dstDir: string) => Promise<void>
}

export const SftpPeerTransferModal: React.FC<Props> = ({
  open,
  entry,
  currentServerId,
  servers,
  transferring,
  onClose,
  onSubmit,
}) => {
  const targets = useMemo(
    () => filterPeerTargetServers(servers, currentServerId),
    [servers, currentServerId]
  )
  const [dstServerId, setDstServerId] = useState('')
  const [dstDir, setDstDir] = useState('/tmp')

  useEffect(() => {
    if (!open) return
    setDstServerId((prev) => (targets.some((t) => t.id === prev) ? prev : targets[0]?.id || ''))
    setDstDir('/tmp')
  }, [open, targets])

  if (!entry) return null

  return (
    <ModalShell open={open} onClose={() => { if (!transferring) onClose() }} zIndexClass="z-[60]">
      <div className="w-full max-w-md bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col">
        <div className="px-4 py-3 border-b border-ag-border flex items-center justify-between bg-[#11151f]">
          <div className="flex items-center gap-2">
            <ArrowRightLeft className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-ag-text">跨机传输</h2>
          </div>
          <button
            type="button"
            disabled={transferring}
            onClick={onClose}
            aria-label="关闭跨机传输"
            className="p-1 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form
          className="p-4 space-y-3.5"
          onSubmit={(e) => {
            e.preventDefault()
            if (!dstServerId || !dstDir.trim()) return
            void onSubmit(dstServerId, dstDir)
          }}
        >
          <div className="rounded-lg bg-[#0d1017] border border-ag-border px-3 py-2 text-xs font-mono text-ag-text truncate">
            {entry.path}
          </div>

          <div>
            <label className="block text-xs text-ag-muted mb-1">目标服务器</label>
            {targets.length === 0 ? (
              <div className="text-xs text-ag-subtle py-2">暂无其他服务器</div>
            ) : (
              <select
                value={dstServerId}
                disabled={transferring}
                onChange={(e) => setDstServerId(e.target.value)}
                className="ag-input py-1.5 text-xs"
              >
                {targets.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name} ({s.username}@{s.host})
                  </option>
                ))}
              </select>
            )}
          </div>

          <div>
            <label className="block text-xs text-ag-muted mb-1">目标目录</label>
            <input
              value={dstDir}
              disabled={transferring}
              onChange={(e) => setDstDir(e.target.value)}
              placeholder="/tmp"
              className="ag-input py-1.5 text-xs font-mono"
            />
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={transferring}
              onClick={onClose}
              className="ag-btn-ghost text-xs py-1.5 px-3"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={transferring || !dstServerId || !dstDir.trim()}
              className="ag-btn-primary text-xs py-1.5 px-3.5"
            >
              {transferring && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              传输
            </button>
          </div>
        </form>
      </div>
    </ModalShell>
  )
}
