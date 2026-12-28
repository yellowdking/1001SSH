import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { SessionInfo } from '../../types'
import { formatProxyEndpointLabel, formatProxyRouteTag, ProxyAccelPanel } from './ProxyAccelPanel'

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

describe('ProxyAccelPanel', () => {
  it('renders minimalist ProxyAccelPanel sections without verbose protocol prose', () => {
    expect(formatProxyEndpointLabel(null)).toBe('未开启')
    expect(
      formatProxyEndpointLabel({
        sessionId: 'sess-proxy',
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
