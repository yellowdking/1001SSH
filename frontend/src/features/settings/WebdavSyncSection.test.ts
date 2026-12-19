import { describe, expect, it } from 'vitest'
import {
  buildWebdavSaveRequest,
  formatWebdavProbeFeedback,
  formatWebdavStatus,
  isRemoteExistsGuardError,
} from './WebdavSyncSection'

describe('WebdavSyncSection helpers', () => {
  it('builds save request preserving all existing credentials when inputs are left blank', () => {
    const req = buildWebdavSaveRequest({
      enabled: true,
      url: '',
      hasUrl: true,
      username: '',
      hasUsername: true,
      password: '',
      hasPassword: true,
      syncPassword: '',
      hasSyncPassword: true,
      insecureSkipVerify: true,
    })
    expect(req).toEqual({
      enabled: true,
      url: '',
      keepExistingUrl: true,
      username: '',
      keepExistingUsername: true,
      password: '',
      keepExistingPassword: true,
      syncPassword: '',
      keepExistingSyncPassword: true,
      insecureSkipVerify: true,
    })
  })

  it('replaces existing fields when user types new values', () => {
    const req = buildWebdavSaveRequest({
      enabled: true,
      url: '  https://192.168.1.10:5006/1001ssh  ',
      hasUrl: true,
      username: '  nas  ',
      hasUsername: true,
      password: 'new-dav-password',
      hasPassword: true,
      syncPassword: 'new-sync-password',
      hasSyncPassword: true,
      insecureSkipVerify: false,
    })
    expect(req.keepExistingUrl).toBe(false)
    expect(req.keepExistingUsername).toBe(false)
    expect(req.keepExistingPassword).toBe(false)
    expect(req.keepExistingSyncPassword).toBe(false)
    expect(req.url).toBe('https://192.168.1.10:5006/1001ssh')
    expect(req.username).toBe('nas')
    expect(req.password).toBe('new-dav-password')
    expect(req.syncPassword).toBe('new-sync-password')
  })

  it('formats minimalist probe and sync statuses for redacted view', () => {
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
          configured: true,
          enabled: true,
          hasUrl: true,
          hasUsername: true,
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
