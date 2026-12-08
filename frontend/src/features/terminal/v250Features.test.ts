import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { RemoteProxyStatus, SessionInfo, SetipSyncPromptEvent } from '../../types'
import { AutocompletePopup } from './AutocompletePopup'
import { formatSessionProxyPillLabel, TerminalToolbar } from './TerminalToolbar'
import { formatSetipSyncPromptLabel } from './useSessionPrompts'
import { formatProxyEndpointLabel, formatProxyRouteTag, ProxyAccelPanel } from '../ops/ProxyAccelPanel'
import { formatSetipUpgradeBadge, formatSetipVersionTag } from '../ops/setipRegionUtils'

const sampleSession: SessionInfo = {
  sessionId: 'sess-250',
  serverId: 'srv-250',
  serverName: 'HK-Edge',
  host: '198.51.100.10',
  port: 22,
  username: 'root',
  status: 'connected',
  sftpReady: true,
  homeDir: '/root',
  createdAt: '2026-12-08T03:00:00Z',
}

describe('v2.5.0 desktop UI upgrades: session proxy pill, ProxyAccelPanel, and setip version upgrade states', () => {
  it('formats session proxy toolbar pill in off and active states', () => {
    expect(formatSessionProxyPillLabel(null)).toBe('会话代理')
    const activeStatus: RemoteProxyStatus = {
      sessionId: 'sess-250',
      enabled: true,
      listenPort: 43821,
      viaAppProxy: true,
      activeConns: 1,
      bytesTransferred: 2048,
    }
    expect(formatSessionProxyPillLabel(activeStatus)).toBe('会话代理 :43821')

    const toolbarHtml = renderToStaticMarkup(
      React.createElement(TerminalToolbar, {
        session: sampleSession,
        autocompleteEnabled: true,
        showSearch: false,
        showSftp: false,
        rightDrawer: 'none',
        proxyStatus: activeStatus,
        onToggleProxy: () => {},
        onReconnect: () => {},
        onToggleAutocomplete: () => {},
        onToggleSearch: () => {},
        onToggleSftp: () => {},
        onToggleRightDrawer: () => {},
      })
    )
    expect(toolbarHtml).toContain('会话代理 :43821')
  })

  it('formats setip version tags, upgrade badges, and inline sync prompt banners cleanly', () => {
    expect(formatSetipVersionTag('setip v2.1.0')).toBe('v2.1.0')
    expect(formatSetipVersionTag('2.1.0')).toBe('v2.1.0')
    expect(formatSetipVersionTag('')).toBe('')

    expect(formatSetipUpgradeBadge(false, '2.1.0')).toBe('')
    expect(formatSetipUpgradeBadge(true, '2.1.0')).toBe('可更新 v2.1.0')

    const upgradePrompt: SetipSyncPromptEvent = {
      sessionId: 'sess-250',
      serverId: 'srv-250',
      serverName: 'HK-Edge',
      serverScriptVersion: '2.0.0',
      localScriptVersion: '2.1.0',
      needsScriptUpgrade: true,
      needsListRefresh: true,
    }
    expect(formatSetipSyncPromptLabel(upgradePrompt)).toBe('区域限制可更新 v2.1.0')

    const listOnlyPrompt: SetipSyncPromptEvent = {
      sessionId: 'sess-250',
      serverId: 'srv-250',
      serverName: 'HK-Edge',
      needsScriptUpgrade: false,
      needsListRefresh: true,
    }
    expect(formatSetipSyncPromptLabel(listOnlyPrompt)).toBe('区域限制名单可更新')

    const popupHtml = renderToStaticMarkup(
      React.createElement(AutocompletePopup, {
        suggestions: [],
        selectedIdx: 0,
        setipPrompt: upgradePrompt,
        onSelectIndex: () => {},
        onApply: () => {},
      })
    )
    expect(popupHtml).toContain('区域限制可更新 v2.1.0')
    expect(popupHtml).toContain('更新并推送')
  })

  it('renders minimalist ProxyAccelPanel sections without verbose protocol prose', () => {
    expect(formatProxyEndpointLabel(null)).toBe('未开启')
    expect(
      formatProxyEndpointLabel({
        sessionId: 'sess-250',
        enabled: true,
        listenPort: 43821,
        viaAppProxy: false,
        activeConns: 0,
        bytesTransferred: 0,
      })
    ).toBe('已开启 127.0.0.1:43821')
    expect(formatProxyRouteTag(true)).toBe('全局代理')
    expect(formatProxyRouteTag(false)).toBe('本机直连')

    const panelHtml = renderToStaticMarkup(
      React.createElement(ProxyAccelPanel, {
        session: sampleSession,
        onToast: () => {},
      })
    )
    expect(panelHtml).toContain('会话代理')
    expect(panelHtml).toContain('未开启')
    expect(panelHtml).toContain('本机直连')
    expect(panelHtml).toContain('系统更新')
    expect(panelHtml).toContain('更新系统')
    expect(panelHtml).toContain('刷新软件源')
    expect(panelHtml).toContain('拉取脚本 / 文件')
    expect(panelHtml).toContain('拉取到服务器')
    expect(panelHtml).toContain('拉取并执行')
  })
})
