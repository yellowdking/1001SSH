import { describe, expect, it } from 'vitest'
import type { AppSettings } from '../../types'
import { buildAppProxyTestPayload, formatProxyTestFeedback } from './AppProxySection'
import { DEFAULT_SETTINGS } from './useSettingsSlice'

describe('AppProxySection', () => {
  it('builds App Proxy test payloads and formats minimalist connectivity results', () => {
    const draft: AppSettings = {
      ...DEFAULT_SETTINGS,
      appProxyEnabled: true,
      appProxyType: 'socks5',
      appProxyHost: ' 127.0.0.1 ',
      appProxyPort: 7890,
      appProxyUsername: ' user1 ',
      appProxyPassword: 'pw1',
    }
    expect(buildAppProxyTestPayload(draft)).toEqual({
      type: 'socks5',
      host: '127.0.0.1',
      port: 7890,
      username: 'user1',
      password: 'pw1',
    })

    expect(formatProxyTestFeedback({ ok: true, latencyMs: 142, message: 'OK' })).toEqual({
      ok: true,
      text: '已连通 142ms',
    })
    expect(formatProxyTestFeedback({ ok: false, latencyMs: 0, message: '代理认证失败' })).toEqual({
      ok: false,
      text: '代理认证失败',
    })
  })
})
