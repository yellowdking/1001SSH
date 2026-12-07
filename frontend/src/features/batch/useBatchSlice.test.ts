import { describe, expect, it, vi } from 'vitest'
import type { ServerView, SessionInfo } from '../../types'
import {
  createBatchActions,
  extractServerGroups,
  formatBatchResultBadge,
  getBroadcastTargetIds,
  isAutomaticTerminalReply,
  selectGroupServers,
  toggleServerSelection,
} from './useBatchSlice'

function srv(id: string, group = '生产'): ServerView {
  return {
    id,
    name: `s-${id}`,
    group,
    color: '#6366f1',
    host: `10.0.0.${id}`,
    port: 22,
    username: 'root',
    authType: 'password',
    hasPassword: true,
    proxy: { type: 'none', host: '', port: 0, username: '', hasPassword: false },
    jumpHost: { mode: 'none', hasPassword: false },
    timeoutSeconds: 15,
    keepAliveSeconds: 30,
    defaultRemotePath: '',
    startupCommand: '',
    notes: '',
    createdAt: '',
    updatedAt: '',
  }
}

function sess(sessionId: string, status: SessionInfo['status'] = 'connected'): SessionInfo {
  return {
    sessionId,
    serverId: 's1',
    serverName: 'Node',
    host: '10.0.0.1',
    port: 22,
    username: 'root',
    status,
    sftpReady: true,
    homeDir: '/root',
    createdAt: '',
  }
}

describe('batch slice', () => {
  it('manages groups, selections, result badges, and broadcast target IDs', () => {
    const servers = [srv('1', '生产'), srv('2', '测试'), srv('3', '生产')]
    expect(extractServerGroups(servers)).toEqual(['测试', '生产'])
    expect(selectGroupServers(servers, '生产')).toEqual(['1', '3'])
    expect(toggleServerSelection(['1'], '2')).toEqual(['1', '2'])
    expect(toggleServerSelection(['1', '2'], '1')).toEqual(['2'])

    expect(
      formatBatchResultBadge({ serverId: '1', serverName: 'A', host: '1.1.1.1', ok: true, exitCode: 0, durationMs: 42, output: 'ok' })
    ).toBe('成功 42ms')
    expect(
      formatBatchResultBadge({ serverId: '2', serverName: 'B', host: '2.2.2.2', ok: false, exitCode: 1, durationMs: 120, output: '', error: 'err' })
    ).toBe('失败 (1)')
    expect(
      formatBatchResultBadge({ serverId: '3', serverName: 'C', host: '3.3.3.3', ok: false, exitCode: 0, durationMs: 50, output: '', error: 'timeout' })
    ).toBe('失败')

    expect(getBroadcastTargetIds([sess('a')], true)).toEqual([])
    expect(getBroadcastTargetIds([sess('a'), sess('b', 'connecting')], true)).toEqual([])
    expect(getBroadcastTargetIds([sess('a'), sess('b')], false)).toEqual([])
    expect(getBroadcastTargetIds([sess('a'), sess('b', 'connecting'), sess('c')], true)).toEqual(['a', 'c'])
  })

  it('filters automatic terminal DSR/DA/OSC escape replies from user broadcast input', () => {
    expect(isAutomaticTerminalReply('\x1b[0n')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b[24;80R')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b[?1;2c')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b[>0;276;0c')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b]10;rgb:ffff/ffff/ffff\x1b\\')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b[I')).toBe(true)
    expect(isAutomaticTerminalReply('\x1b[O')).toBe(true)

    expect(isAutomaticTerminalReply('ls -la\r')).toBe(false)
    expect(isAutomaticTerminalReply('\x1b[A')).toBe(false)
    expect(isAutomaticTerminalReply('\x1b[200~echo hi\x1b[201~')).toBe(false)
  })

  it('executes batch commands and broadcasts terminal input', async () => {
    const exec = vi.fn().mockResolvedValue([
      { serverId: '1', serverName: 's-1', host: '10.0.0.1', ok: true, exitCode: 0, durationMs: 18, output: 'Linux' },
    ])
    const broadcast = vi.fn().mockResolvedValue(2)
    const actions = createBatchActions({ exec, broadcast })

    await expect(actions.exec({ serverIds: ['1'], command: '   ' })).rejects.toThrow('请输入执行命令')
    await expect(actions.exec({ serverIds: [], command: 'id' })).rejects.toThrow('请选择服务器')

    const res = await actions.exec({ serverIds: ['1'], command: ' uname -s ' })
    expect(res).toHaveLength(1)
    expect(exec).toHaveBeenCalledWith({ serverIds: ['1'], command: 'uname -s' })

    expect(await actions.broadcast(['a', 'b'], 'ls\r')).toBe(2)
    expect(broadcast).toHaveBeenCalledWith(['a', 'b'], 'ls\r')
  })
})
