import { describe, expect, it, vi } from 'vitest'
import type { VaultSnapshotInfo } from '../../types'
import { createSnapshotsActions, formatSnapshotMeta } from './useSnapshotsSlice'

const snap: VaultSnapshotInfo = {
  id: 'snap-1',
  createdAt: '2026-12-07T06:00:05Z',
  reason: '手动快照',
  sizeBytes: 2048,
  serverCount: 4,
  keyCount: 2,
  shortcutCount: 8,
  tunnelCount: 3,
}

describe('snapshots slice', () => {
  it('formats snapshot summary concisely with HH:mm:ss, shortcutCount, and tunnelCount', () => {
    const text = formatSnapshotMeta(snap)
    expect(text).toContain('· 主机 4 · 密钥 2 · 快捷 8 · 隧道 3')
    expect(text).toMatch(/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} · 主机 4 · 密钥 2 · 快捷 8 · 隧道 3$/)
  })

  it('lists, creates, restores, and deletes snapshots', async () => {
    const list = vi.fn().mockResolvedValue([snap])
    const create = vi.fn().mockResolvedValue(snap)
    const restore = vi.fn().mockResolvedValue(snap)
    const remove = vi.fn().mockResolvedValue(undefined)
    const actions = createSnapshotsActions({ list, create, restore, remove })

    expect(await actions.list()).toEqual([snap])
    await actions.create('手动快照')
    expect(create).toHaveBeenCalledWith('手动快照')
    await actions.restore('snap-1')
    expect(restore).toHaveBeenCalledWith('snap-1')
    await actions.remove('snap-1')
    expect(remove).toHaveBeenCalledWith('snap-1')
    expect(list).toHaveBeenCalledTimes(4)
  })
})
