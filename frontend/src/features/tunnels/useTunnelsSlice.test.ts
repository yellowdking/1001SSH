import { describe, expect, it, vi } from 'vitest'
import type { TunnelView } from '../../types'
import {
  countRunningTunnels,
  createTunnelsActions,
  filterTunnelsByServer,
  formatTunnelCopyAddr,
  formatTunnelModeLabel,
  formatTunnelRoute,
  formatTunnelStatusLabel,
  makeDefaultTunnelRule,
  upsertTunnelView,
  validateTunnelDraft,
} from './useTunnelsSlice'

function sampleTunnel(overrides: Partial<TunnelView> = {}): TunnelView {
  return {
    id: 't1',
    serverId: 's1',
    serverName: 'Node-1',
    name: 'Web',
    mode: 'local',
    bindHost: '127.0.0.1',
    listenPort: 8080,
    targetHost: '127.0.0.1',
    targetPort: 80,
    autoStart: false,
    status: 'stopped',
    listenAddr: '127.0.0.1:8080',
    targetAddr: '127.0.0.1:80',
    activeConns: 0,
    bytesTx: 0,
    bytesRx: 0,
    ...overrides,
  }
}

describe('tunnels slice', () => {
  it('formats labels, routes, copy addresses, and running counts minimally', () => {
    expect(formatTunnelModeLabel('local')).toBe('本地')
    expect(formatTunnelModeLabel('remote')).toBe('远程')
    expect(formatTunnelModeLabel('dynamic')).toBe('动态')
    expect(formatTunnelStatusLabel('running')).toBe('运行中')
    expect(formatTunnelStatusLabel('stopped')).toBe('已停止')
    expect(formatTunnelStatusLabel('error')).toBe('异常')

    expect(formatTunnelRoute(sampleTunnel())).toBe('127.0.0.1:8080 → 127.0.0.1:80')
    expect(formatTunnelRoute(sampleTunnel({ mode: 'dynamic', listenAddr: '127.0.0.1:1080' }))).toBe(
      'SOCKS5 127.0.0.1:1080'
    )
    expect(formatTunnelCopyAddr(sampleTunnel({ mode: 'local', listenAddr: '127.0.0.1:8080' }))).toBe('127.0.0.1:8080')
    expect(formatTunnelCopyAddr(sampleTunnel({ mode: 'dynamic', listenAddr: '127.0.0.1:1080' }))).toBe('socks5://127.0.0.1:1080')
    expect(
      countRunningTunnels([
        sampleTunnel({ id: 't1', serverId: 's1', status: 'running' }),
        sampleTunnel({ id: 't2', serverId: 's2', status: 'running' }),
        sampleTunnel({ id: 't3', serverId: 's1', status: 'stopped' }),
      ])
    ).toBe(2)
    expect(
      countRunningTunnels(
        [
          sampleTunnel({ id: 't1', serverId: 's1', status: 'running' }),
          sampleTunnel({ id: 't2', serverId: 's2', status: 'running' }),
        ],
        's1'
      )
    ).toBe(1)
  })

  it('validates tunnel draft rules across modes including random port 0 for local/dynamic', () => {
    const base = makeDefaultTunnelRule('s1')
    expect(validateTunnelDraft(base)).toBeNull()
    expect(validateTunnelDraft({ ...base, listenPort: 0 })).toBeNull()
    expect(validateTunnelDraft({ ...base, serverId: '' })).toBe('请选择服务器')
    expect(validateTunnelDraft({ ...base, listenPort: 70000 })).toBe('监听端口需在 0-65535 之间')
    expect(validateTunnelDraft({ ...base, mode: 'remote', listenPort: 0 })).toBe('监听端口需在 1-65535 之间')
    expect(validateTunnelDraft({ ...base, targetHost: '  ' })).toBe('请输入目标地址')
    expect(validateTunnelDraft({ ...base, mode: 'dynamic', listenPort: 0, targetHost: '', targetPort: 0 })).toBeNull()
  })

  it('upserts and filters tunnel views', () => {
    const t1 = sampleTunnel({ id: 't1', serverId: 's1' })
    const t2 = sampleTunnel({ id: 't2', serverId: 's2' })
    const list = upsertTunnelView([t1], t2)
    expect(list).toHaveLength(2)
    const updated = upsertTunnelView(list, { ...t1, status: 'running' })
    expect(updated[0].status).toBe('running')
    expect(filterTunnelsByServer(updated, 's2').map((t) => t.id)).toEqual(['t2'])
    expect(filterTunnelsByServer(updated, '')).toHaveLength(2)
  })

  it('dispatches start, stop, save, autoStart toggle, and delete', async () => {
    const stopped = sampleTunnel({ status: 'stopped' })
    const running = sampleTunnel({ status: 'running' })
    const deps = {
      list: vi.fn().mockResolvedValue([stopped]),
      save: vi.fn().mockImplementation(async (r) => ({ ...stopped, ...r })),
      remove: vi.fn().mockResolvedValue(undefined),
      start: vi.fn().mockResolvedValue(running),
      stop: vi.fn().mockResolvedValue(undefined),
    }
    const actions = createTunnelsActions(deps)
    expect(await actions.list()).toEqual([stopped])
    expect((await actions.toggleRun(stopped)).status).toBe('running')
    expect(deps.start).toHaveBeenCalledWith('t1')
    expect((await actions.toggleRun(running)).status).toBe('stopped')
    expect(deps.stop).toHaveBeenCalledWith('t1')

    const autoToggled = await actions.toggleAutoStart(stopped)
    expect(autoToggled.autoStart).toBe(true)
    expect(deps.save).toHaveBeenCalledWith(expect.objectContaining({ id: 't1', autoStart: true }))

    await actions.remove('t1')
    expect(deps.remove).toHaveBeenCalledWith('t1')
  })
})
