import { describe, expect, it } from 'vitest'
import {
  buildWebdavSaveRequest,
  formatWebdavProbeFeedback,
  formatWebdavStatus,
  isRemoteExistsGuardError,
} from './WebdavSyncSection'

describe('WebdavSyncSection helpers', () => {
  it('builds save request preserving existing passwords when inputs are left blank', () => {
    const req = buildWebdavSaveRequest({
      enabled: true,
      url: '  https://192.168.1.10:5006/1001ssh  ',
      username: '  nas  ',
      password: '',
      hasPassword: true,
      syncPassword: '',
      hasSyncPassword: true,
      insecureSkipVerify: true,
    })
    expect(req).toEqual({
      enabled: true,
      url: 'https://192.168.1.10:5006/1001ssh',
      username: 'nas',
      password: '',
      keepExistingPassword: true,
      syncPassword: '',
      keepExistingSyncPassword: true,
      insecureSkipVerify: true,
    })
  })

  it('replaces existing passwords when user types new values', () => {
    const req = buildWebdavSaveRequest({
      enabled: true,
      url: 'https://192.168.1.10:5006/1001ssh',
      username: 'nas',
      password: 'new-dav-password',
      hasPassword: true,
      syncPassword: 'new-sync-password',
      hasSyncPassword: true,
      insecureSkipVerify: false,
    })
    expect(req.keepExistingPassword).toBe(false)
    expect(req.keepExistingSyncPassword).toBe(false)
    expect(req.password).toBe('new-dav-password')
    expect(req.syncPassword).toBe('new-sync-password')
  })

  it('formats minimalist probe and sync statuses', () => {
    expect(formatWebdavProbeFeedback({ ok: true, latencyMs: 18, remoteExists: true, message: '已连通 18ms' })).toEqual({
      ok: true,
      text: '已连通 18ms',
    })
    expect(formatWebdavProbeFeedback({ ok: false, latencyMs: 0, remoteExists: false, message: '认证失败' })).toEqual({
      ok: false,
      text: '认证失败',
    })
    expect(
      formatWebdavStatus(
        {
          enabled: true,
          url: 'https://192.168.1.10:5006/1001ssh',
          username: 'nas',
          hasPassword: true,
          hasSyncPassword: true,
          insecureSkipVerify: false,
          syncing: true,
        },
        null
      )
    ).toEqual({ ok: true, text: '同步中...' })
    expect(isRemoteExistsGuardError('ERR_WEBDAV_REMOTE_EXISTS:云端已有备份')).toBe(true)
    expect(isRemoteExistsGuardError('认证失败')).toBe(false)
  })
})
