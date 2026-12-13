import { describe, expect, it, vi } from 'vitest'
import type { OpsSnapshot } from '../../types'
import { createOpsActions, formatPortProcess, isContainerRunning } from './useOpsSlice'

const sampleSnap: OpsSnapshot = {
  ports: [{ proto: 'tcp', localAddr: '0.0.0.0', port: 80, pid: 1024, process: 'nginx' }],
  processes: [{ pid: 1024, user: 'root', cpuPercent: 2.5, memPercent: 1.2, command: 'nginx: master' }],
  containers: [{ id: 'c1', name: 'web', image: 'nginx:alpine', state: 'running', status: 'Up 2 hours', ports: '80/tcp' }],
  dockerAvailable: true,
  collectedAt: '2026-12-07T06:00:00Z',
}

describe('ops slice', () => {
  it('formats port process labels and detects container state', () => {
    expect(formatPortProcess({ proto: 'tcp', localAddr: '0.0.0.0', port: 22, pid: 99, process: 'sshd' })).toBe('sshd (99)')
    expect(formatPortProcess({ proto: 'tcp', localAddr: '0.0.0.0', port: 22, pid: 0, process: 'sshd' })).toBe('sshd')
    expect(formatPortProcess({ proto: 'tcp', localAddr: '0.0.0.0', port: 22, pid: 0, process: '' })).toBe('-')

    expect(isContainerRunning({ id: '1', name: 'a', image: 'x', state: 'running', status: '', ports: '' })).toBe(true)
    expect(isContainerRunning({ id: '2', name: 'b', image: 'x', state: 'exited', status: 'Exited (0)', ports: '' })).toBe(false)
    expect(isContainerRunning({ id: '3', name: 'c', image: 'x', state: '', status: 'Up 5 minutes', ports: '' })).toBe(true)
  })

  it('executes inspect, kill, docker action, and logs calls', async () => {
    const inspect = vi.fn().mockResolvedValue(sampleSnap)
    const killProcess = vi.fn().mockResolvedValue(undefined)
    const dockerAction = vi.fn().mockResolvedValue(undefined)
    const dockerLogs = vi.fn().mockResolvedValue('line1\nline2')

    const actions = createOpsActions({ inspect, killProcess, dockerAction, dockerLogs })
    expect(await actions.inspect('sess-1')).toEqual(sampleSnap)

    await actions.killAndRefresh('sess-1', 1024, false)
    expect(killProcess).toHaveBeenCalledWith('sess-1', 1024, false)
    expect(inspect).toHaveBeenCalledTimes(2)

    await actions.dockerActionAndRefresh('sess-1', 'c1', 'restart')
    expect(dockerAction).toHaveBeenCalledWith('sess-1', 'c1', 'restart')
    expect(inspect).toHaveBeenCalledTimes(3)

    expect(await actions.fetchLogs('sess-1', 'c1', 120)).toBe('line1\nline2')
    expect(dockerLogs).toHaveBeenCalledWith('sess-1', 'c1', 120)

    const composeRunUpdate = vi.fn().mockResolvedValue(undefined)
    const composeActions = createOpsActions({
      inspect,
      killProcess,
      dockerAction,
      dockerLogs,
      composeRunUpdate,
    })
    await composeActions.composeUpdateAndRefresh('sess-1', '/opt/metatube', 'proxy', [])
    expect(composeRunUpdate).toHaveBeenCalledWith('sess-1', '/opt/metatube', 'proxy', [])
  })
})
