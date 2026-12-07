import { useCallback, useEffect, useRef, useState } from 'react'
import type { VaultSnapshotInfo } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'

export function formatSnapshotTime(iso: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function formatSnapshotMeta(s: VaultSnapshotInfo): string {
  return `${formatSnapshotTime(s.createdAt)} · 主机 ${s.serverCount} · 密钥 ${s.keyCount} · 快捷 ${s.shortcutCount ?? 0} · 隧道 ${s.tunnelCount ?? 0}`
}

export interface SnapshotsDeps {
  list: () => Promise<VaultSnapshotInfo[]>
  create: (reason?: string) => Promise<VaultSnapshotInfo>
  restore: (id: string) => Promise<VaultSnapshotInfo>
  remove: (id: string) => Promise<void>
}

export function createSnapshotsActions(deps: SnapshotsDeps) {
  const list = async () => (await deps.list()) || []
  return {
    list,
    create: async (reason = '') => {
      await deps.create(reason)
      return list()
    },
    restore: async (id: string) => {
      await deps.restore(id)
      return list()
    },
    remove: async (id: string) => {
      await deps.remove(id)
      return list()
    },
  }
}

const defaultDeps: SnapshotsDeps = {
  list: () => api.listVaultSnapshots(),
  create: (reason = '') => api.createVaultSnapshot(reason),
  restore: (id) => api.restoreVaultSnapshot(id),
  remove: (id) => api.deleteVaultSnapshot(id),
}

export function useSnapshotsSlice(
  onRestored: () => void,
  onToast: (msg: string, type?: 'info' | 'error') => void
) {
  const [snapshots, setSnapshots] = useState<VaultSnapshotInfo[]>([])
  const [busy, setBusy] = useState(false)
  const mountedRef = useRef(true)
  const actionsRef = useRef(createSnapshotsActions(defaultDeps))

  const run = useCallback(
    async (fn: () => Promise<VaultSnapshotInfo[]>, okMsg?: string, restored = false) => {
      setBusy(true)
      try {
        const list = await fn()
        if (!mountedRef.current) return
        setSnapshots(list)
        if (restored) onRestored()
        if (okMsg) onToast(okMsg)
      } catch (err) {
        if (mountedRef.current) onToast(errMsg(err), 'error')
      } finally {
        if (mountedRef.current) setBusy(false)
      }
    },
    [onRestored, onToast]
  )

  const refresh = useCallback(() => run(actionsRef.current.list), [run])
  const create = useCallback(() => run(() => actionsRef.current.create('手动快照'), '已创建快照'), [run])
  const restore = useCallback((id: string) => run(() => actionsRef.current.restore(id), '已恢复快照', true), [run])
  const remove = useCallback((id: string) => run(() => actionsRef.current.remove(id), '已删除快照'), [run])

  useEffect(() => {
    mountedRef.current = true
    void refresh()
    return () => {
      mountedRef.current = false
    }
  }, [refresh])

  return { snapshots, busy, refresh, create, restore, remove }
}
