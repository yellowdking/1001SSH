import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { RemoteProxyStatus, SessionInfo } from '../../types'
import { formatSessionProxyPillLabel, TerminalToolbar } from './TerminalToolbar'

const sampleSession: SessionInfo = {
  sessionId: 'sess-proxy',
  serverId: 'srv-proxy',
  serverName: 'HK-Edge',
  host: '198.51.100.10',
  port: 22,
  username: 'root',
  status: 'connected',
  sftpReady: true,
  homeDir: '/root',
  createdAt: '2026-12-08T03:00:00Z',
}

describe('TerminalToolbar', () => {
  it('formats session proxy toolbar pill in off and active states', () => {
    expect(formatSessionProxyPillLabel(null)).toBe('会话代理')
    const activeStatus: RemoteProxyStatus = {
      sessionId: 'sess-proxy',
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
})
