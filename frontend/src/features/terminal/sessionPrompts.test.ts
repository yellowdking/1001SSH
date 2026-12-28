import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type { ComposeUpdatePrompt, SetipSyncPromptEvent } from '../../types'
import { AutocompletePopup } from './AutocompletePopup'
import {
  composePromptKey,
  formatComposePromptSummary,
  formatSetipSyncPromptLabel,
  normalizePosixDir,
  shouldShowComposePrompt,
} from './useSessionPrompts'
import { formatSetipUpgradeBadge, formatSetipVersionTag } from '../ops/setipRegionUtils'

describe('session prompt banners', () => {
  it('renders minimalist Compose Folder Update Bar in the Smart Autocomplete slot and hides on CWD change or dismiss', () => {
    const prompt: ComposeUpdatePrompt = {
      sessionId: 'sess-1',
      serverId: 'srv-1',
      dir: '/opt/npm',
      composeFile: 'docker-compose.yml',
      images: [
        { service: 'app', image: 'jc21/nginx-proxy-manager:latest', hasUpdate: true },
        { service: 'db', image: 'mariadb:11', hasUpdate: true },
      ],
      checkedAt: '2026-12-08T02:00:00Z',
    }

    const dismissed = new Set<string>()
    expect(normalizePosixDir('/opt/npm/')).toBe('/opt/npm')
    expect(shouldShowComposePrompt(prompt, 'sess-1', '/opt/npm/', dismissed)).toBe(true)
    expect(shouldShowComposePrompt(prompt, 'sess-1', '/var/log', dismissed)).toBe(false)

    expect(formatComposePromptSummary(prompt)).toEqual({
      primaryImage: 'jc21/nginx-proxy-manager:latest',
      extraCount: 1,
    })

    // Idle in /opt/npm with empty suggestions -> renders minimalist compose update bar
    const idleHtml = renderToStaticMarkup(
      React.createElement(AutocompletePopup, {
        suggestions: [],
        selectedIdx: 0,
        composePrompt: prompt,
        onSelectIndex: () => {},
        onApply: () => {},
      })
    )
    expect(idleHtml).toContain('检测到新版本')
    expect(idleHtml).toContain('jc21/nginx-proxy-manager:latest')
    expect(idleHtml).toContain('+1')
    expect(idleHtml).toContain('直接更新')
    expect(idleHtml).toContain('代理更新')
    expect(idleHtml).toContain('✕')

    // Progress running -> renders minimalist progress bar
    const progHtml = renderToStaticMarkup(
      React.createElement(AutocompletePopup, {
        suggestions: [],
        selectedIdx: 0,
        composePrompt: prompt,
        composeProgress: {
          sessionId: 'sess-1',
          dir: '/opt/npm',
          mode: 'proxy',
          stage: 'pull',
          percent: 48,
          message: '拉取镜像 48%',
          done: false,
        },
        onSelectIndex: () => {},
        onApply: () => {},
      })
    )
    expect(progHtml).toContain('拉取镜像 48%')
    expect(progHtml).toContain('48%')

    // Dismissing hides prompt for `(sessionId, dir)`
    dismissed.add(composePromptKey('sess-1', '/opt/npm'))
    expect(shouldShowComposePrompt(prompt, 'sess-1', '/opt/npm', dismissed)).toBe(false)
  })

  it('formats setip version tags, upgrade badges, and inline sync prompt banners cleanly', () => {
    expect(formatSetipVersionTag('setip v2.1.0')).toBe('v2.1.0')
    expect(formatSetipVersionTag('2.1.0')).toBe('v2.1.0')
    expect(formatSetipVersionTag('')).toBe('')

    expect(formatSetipUpgradeBadge(false, '2.1.0')).toBe('')
    expect(formatSetipUpgradeBadge(true, '2.1.0')).toBe('可更新 v2.1.0')

    const upgradePrompt: SetipSyncPromptEvent = {
      sessionId: 'sess-proxy',
      serverId: 'srv-proxy',
      serverName: 'HK-Edge',
      serverScriptVersion: '2.0.0',
      localScriptVersion: '2.1.0',
      needsScriptUpgrade: true,
      needsListRefresh: true,
    }
    expect(formatSetipSyncPromptLabel(upgradePrompt)).toBe('区域限制可更新 v2.1.0')

    const listOnlyPrompt: SetipSyncPromptEvent = {
      sessionId: 'sess-proxy',
      serverId: 'srv-proxy',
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
})
