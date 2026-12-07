import { describe, expect, it } from 'vitest'
import { syncApi } from '../../wailsSyncApi'
import {
  advanceUnlockTap,
  applySyncInputPaste,
  certExpiryAlert,
  formatPingSummary,
  formatRelaySummary,
  formatRoomCodeDisplay,
  formatSasDisplay,
  formatSyncCodeOrUriInput,
  isReadySyncCodeOrUri,
  normalizeSynctoolUri,
  parseSyncTimestampMs,
  redactSyncUri,
} from './syncUri'

describe('syncUri helpers', () => {
  it('redacts #k= and #s= fragments from synctool URIs', () => {
    const raw = 'synctool://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843#k=SECRET_ACCESS_KEY_32_CHARS_MINIMUM'
    expect(redactSyncUri(raw)).toBe('synctool://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843#[REDACTED]')
    expect(redactSyncUri(raw)).not.toContain('SECRET_ACCESS_KEY')
  })

  it('formats minimal relay and connectivity summaries for disabled, default, and custom modes', () => {
    expect(formatRelaySummary(null)).toBe('未配置')
    expect(formatRelaySummary(undefined)).toBe('未配置')
    expect(
      formatRelaySummary({
        mode: 'disabled',
        endpoint: '',
        redactedUri: '',
      })
    ).toBe('未配置')
    expect(
      formatRelaySummary({
        mode: 'default',
        endpoint: 'https://62.234.66.51:36125',
        redactedUri: 'synctool://relay?v=1#[REDACTED]',
      })
    ).toBe('官方默认中继')
    expect(
      formatRelaySummary({
        mode: 'custom',
        endpoint: 'https://relay.example.com:54843',
        redactedUri: 'synctool://relay?v=1&u=https%3A%2F%2Frelay.example.com%3A54843#[REDACTED]',
      })
    ).toBe('https://relay.example.com:54843')
    expect(
      formatRelaySummary({
        mode: 'custom',
        endpoint: '',
        redactedUri: 'synctool://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843#k=TOP_SECRET',
      })
    ).toBe('synctool://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843#[REDACTED]')
    expect(formatPingSummary(1748)).toBe('已连通 1748ms')
  })

  it('tracks 7-tap unlock progression and resets cleanly after the 3s window expires', () => {
    let state = { count: 0, lastTapTs: 0, triggered: false }
    const base = 10_000
    for (let i = 1; i <= 6; i++) {
      state = advanceUnlockTap(state.count, state.lastTapTs, base + i * 400)
      expect(state.count).toBe(i)
      expect(state.triggered).toBe(false)
    }
    // 7th tap within 3000ms triggers unlock dialog and resets counter
    state = advanceUnlockTap(state.count, state.lastTapTs, base + 7 * 400)
    expect(state).toEqual({ count: 0, lastTapTs: 0, triggered: true })

    // Timeout > 3000ms resets streak to tap #1
    let slow = advanceUnlockTap(0, 0, 20_000)
    slow = advanceUnlockTap(slow.count, slow.lastTapTs, 21_500)
    slow = advanceUnlockTap(slow.count, slow.lastTapTs, 24_500) // exact 3000ms boundary stays in window (count=3)
    expect(slow.count).toBe(3)
    expect(slow.triggered).toBe(false)

    slow = advanceUnlockTap(slow.count, slow.lastTapTs, 27_501) // 3001ms gap resets to 1!
    expect(slow).toEqual({ count: 1, lastTapTs: 27_501, triggered: false })

    // Clock rollback resets safely to 1
    expect(advanceUnlockTap(4, 50_000, 49_000)).toEqual({
      count: 1,
      lastTapTs: 49_000,
      triggered: false,
    })
  })

  it('preserves synctool://pair URIs verbatim while normalizing 8-char Crockford Base32 room codes', () => {
    const uri = 'synctool://pair?v=1&r=01AB9XYZ&m=1&p=oneshot#s=CaseSensitive_b64u-Secret'
    expect(formatSyncCodeOrUriInput(`  ${uri}  `)).toBe(uri)
    expect(isReadySyncCodeOrUri(uri)).toBe(true)

    // Crockford Base32 maps O->0, I/L->1 and keeps 0/1 intact!
    expect(formatSyncCodeOrUriInput('o1il-9k7m')).toBe('0111-9K7M')
    expect(isReadySyncCodeOrUri('0111-9K7M')).toBe(true)
    expect(isReadySyncCodeOrUri('0111')).toBe(false)

    // Wrapped multi-line synctool://relay and synctool://pair URIs from terminals strip \r, \n, \t, and spaces.
    const wrappedRelay =
      '  SYNCTOOL://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843\r\n  &pin=' +
      'a'.repeat(64) +
      '\t\n #k=SecretKey_CaseSensitive_123456  '
    expect(normalizeSynctoolUri(wrappedRelay)).toBe(
      `SYNCTOOL://relay?v=1&u=https%3A%2F%2F1.2.3.4%3A54843&pin=${'a'.repeat(64)}#k=SecretKey_CaseSensitive_123456`
    )
    const wrappedPair = 'synctool://pair?v=1&r=01AB9XYZ\n  &m=1&p=oneshot\r\n#s=CaseSensitive_Secret'
    expect(applySyncInputPaste('', wrappedPair, 0, 0, formatSyncCodeOrUriInput)).toBe(
      'synctool://pair?v=1&r=01AB9XYZ&m=1&p=oneshot#s=CaseSensitive_Secret'
    )
    expect(isReadySyncCodeOrUri(wrappedPair)).toBe(true)
  })

  it('formats SAS, room codes, timestamps, and cert rotation alerts accurately', () => {
    expect(formatSasDisplay('482910')).toBe('482-910')
    expect(formatRoomCodeDisplay('4K9M2P7X')).toBe('4K9M-2P7X')
    expect(parseSyncTimestampMs(1764300000)).toBe(1764300000 * 1000)

    const urgentIso = new Date(Date.now() + 3 * 86_400_000).toISOString()
    expect(certExpiryAlert(urgentIso, false).level).toBe('urgent')

    const warnIso = new Date(Date.now() + 20 * 86_400_000).toISOString()
    expect(certExpiryAlert(warnIso, false).level).toBe('warn')

    const healthyIso = new Date(Date.now() + 180 * 86_400_000).toISOString()
    expect(certExpiryAlert(healthyIso, false).level).toBe('none')
  })

  it('maps all 22 syncApi methods to exact locked Go Wails RPC names and arguments', async () => {
    const calls: Array<[string, unknown[]]> = []
    const appProxy = new Proxy<Record<string, (...args: unknown[]) => Promise<unknown>>>(
      {},
      {
        get: (_target, prop: string) => (...args: unknown[]) => {
          calls.push([prop, args])
          return Promise.resolve({})
        },
      }
    )
    ;(globalThis as unknown as { window: Window }).window = {
      go: { main: { App: appProxy } },
    } as unknown as Window

    await syncApi.getSyncOverview()
    await syncApi.setCustomSyncRelay('synctool://relay?v=1&u=https%3A%2F%2Fexample.com#k=abc')
    await syncApi.unlockOfficialSyncRelay('1001xxbox')
    await syncApi.testSyncRelay('')
    await syncApi.setSyncDeviceLabel('Office-PC')
    await syncApi.listSyncInbox()
    await syncApi.startWatchSyncInbox()
    await syncApi.stopWatchSyncInbox()
    await syncApi.sendSyncToDevice('dev-1', 'auto')
    await syncApi.applyInboxSync('item-1', 'merge')
    await syncApi.dismissInboxItem('item-2')
    await syncApi.revokeSyncDevice('dev-1')
    await syncApi.startSyncDeviceBind(1, true)
    await syncApi.acceptSyncDeviceBind('01AB-9XYZ')
    await syncApi.startSyncOneShotSend(2, false)
    await syncApi.startSyncReceive('synctool://pair?v=1&r=01AB9XYZ&m=1&p=oneshot#s=secret')
    await syncApi.getSyncFlowStatus('sess-1')
    await syncApi.submitSyncSasInput('sess-1', '482910')
    await syncApi.confirmSyncSas('sess-1', true)
    await syncApi.cancelSyncFlow('sess-1')
    await syncApi.applySyncReceive('prev-1', 'overwrite')
    await syncApi.clearSyncPreview('prev-1')

    expect(calls).toEqual([
      ['GetSyncOverview', []],
      ['SetCustomSyncRelay', ['synctool://relay?v=1&u=https%3A%2F%2Fexample.com#k=abc']],
      ['UnlockOfficialSyncRelay', ['1001xxbox']],
      ['TestSyncRelay', ['']],
      ['SetSyncDeviceLabel', ['Office-PC']],
      ['ListSyncInbox', []],
      ['StartWatchSyncInbox', []],
      ['StopWatchSyncInbox', []],
      ['SendSyncToDevice', ['dev-1', 'auto']],
      ['ApplyInboxSync', ['item-1', 'merge']],
      ['DismissInboxItem', ['item-2']],
      ['RevokeSyncDevice', ['dev-1']],
      ['StartSyncDeviceBind', [1, true]],
      ['AcceptSyncDeviceBind', ['01AB-9XYZ']],
      ['StartSyncOneShotSend', [2, false]],
      ['StartSyncReceive', ['synctool://pair?v=1&r=01AB9XYZ&m=1&p=oneshot#s=secret']],
      ['GetSyncFlowStatus', ['sess-1']],
      ['SubmitSyncSASInput', ['sess-1', '482910']],
      ['ConfirmSyncSAS', ['sess-1', true']],
      ['CancelSyncFlow', ['sess-1']],
      ['ApplySyncReceive', ['prev-1', 'overwrite']],
      ['ClearSyncPreview', ['prev-1']],
    ])
  })
})
