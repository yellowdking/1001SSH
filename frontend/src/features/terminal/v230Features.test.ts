import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import type {
  AppSettings,
  CompletionItem,
  ComposeUpdatePrompt,
  SetipComboPreset,
  SetipListCacheStatus,
} from '../../types'
import {
  MAX_AUTOCOMPLETE_SUGGESTIONS,
  computeGhostCompletionPreview,
  resolveCompletionCategoryBadge,
} from './autocomplete'
import { AutocompletePopup } from './AutocompletePopup'
import {
  composePromptKey,
  formatComposePromptSummary,
  normalizePosixDir,
  shouldShowComposePrompt,
} from './useSessionPrompts'
import {
  SETIP_PROVINCES,
  buildDefaultComboName,
  deriveComboKey,
  findMatchingSavedCombo,
  formatRegionSelectionLabel,
  formatSetipCacheBadge,
  selectCountryPreset,
  toggleProvinceSelection,
} from '../ops/setipRegionUtils'
import {
  buildAppProxyTestPayload,
  formatProxyTestFeedback,
} from '../settings/AppProxySection'
import { DEFAULT_SETTINGS } from '../settings/useSettingsSlice'

describe('v2.3.0 desktop features: 8-item autocomplete, ghost preview, compose bar, setip combo builder, and app proxy', () => {
  it('supports up to 8 diversity-ranked autocomplete items with concise category badges and inline ghost preview', () => {
    expect(MAX_AUTOCOMPLETE_SUGGESTIONS).toBe(8)

    const items: CompletionItem[] = [
      { command: 'logs/', description: '', category: '目录', source: 'dir', insertText: 'cd logs/', score: 920 },
      { command: 'docker-compose.yml', description: '', category: '文件', source: 'file', insertText: 'cat docker-compose.yml', score: 910 },
      { command: 'nginx-proxy', description: '运行中', category: '容器', source: 'subcmd', insertText: 'docker logs nginx-proxy', score: 900 },
      { command: 'nginx:alpine', description: '本地镜像', category: '镜像', source: 'subcmd', insertText: 'docker run nginx:alpine ', score: 880 },
      { command: 'nginx', description: '系统服务', category: '服务', source: 'subcmd', insertText: 'systemctl restart nginx', score: 870 },
      { command: 'web', description: '编排服务', category: 'Compose', source: 'subcmd', insertText: 'docker compose restart web', score: 860 },
      { command: 'main', description: 'Git分支', category: '分支', source: 'subcmd', insertText: 'git checkout main', score: 850 },
      { command: 'dcleanup --all', description: '清理', category: '快捷', source: 'shortcut', insertText: 'dcleanup --all', score: 690 },
      { command: 'extra-9th-item', description: '', category: '历史', source: 'history', insertText: 'extra-9th-item', score: 400 },
    ]

    expect(resolveCompletionCategoryBadge(items[0])).toBe('目录')
    expect(resolveCompletionCategoryBadge(items[1])).toBe('文件')
    expect(resolveCompletionCategoryBadge(items[2])).toBe('容器')
    expect(resolveCompletionCategoryBadge(items[3])).toBe('镜像')
    expect(resolveCompletionCategoryBadge(items[4])).toBe('服务')
    expect(resolveCompletionCategoryBadge(items[5])).toBe('编排')
    expect(resolveCompletionCategoryBadge(items[6])).toBe('分支')
    expect(resolveCompletionCategoryBadge(items[7])).toBe('快捷')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: '地区' })).toBe('区域')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: '端口' })).toBe('端口')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: 'tmux会话' })).toBe('会话')
    expect(resolveCompletionCategoryBadge({ source: 'flag', category: '参数' })).toBe('参数')
    expect(resolveCompletionCategoryBadge({ source: 'builtin', category: '远端命令' })).toBe('远端命令')
    expect(resolveCompletionCategoryBadge({ source: 'history_local', category: '' })).toBe('本机历史')
    expect(resolveCompletionCategoryBadge({ source: 'history', category: '' })).toBe('历史')

    // Ghost preview computation
    expect(computeGhostCompletionPreview('cd lo', items[0])).toEqual({
      typed: 'cd lo',
      ghost: 'gs/',
      replacesToken: false,
    })
    expect(
      computeGhostCompletionPreview('dcu', {
        command: 'docker compose up -d',
        insertText: 'docker compose up -d',
      })
    ).toEqual({
      typed: 'dcu',
      ghost: ' → docker compose up -d',
      replacesToken: true,
    })

    // Render AutocompletePopup with 9 items -> capped to 8 items + ghost preview rendered
    const html = renderToStaticMarkup(
      React.createElement(AutocompletePopup, {
        suggestions: items,
        selectedIdx: 0,
        inputLine: 'cd lo',
        onSelectIndex: () => {},
        onApply: () => {},
      })
    )
    expect(html).toContain('autocomplete-ghost-preview')
    expect(html).toContain('gs/')
    expect(html).toContain('dcleanup --all')
    expect(html).not.toContain('extra-9th-item')
  })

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

  it('builds 34-province combinations, switches country presets cleanly, and formats setip cache badges', () => {
    expect(SETIP_PROVINCES).toHaveLength(34)
    expect(SETIP_PROVINCES[0].name).toBe('北京')
    expect(SETIP_PROVINCES[33].name).toBe('澳门')

    let sel = selectCountryPreset('china')
    expect(sel).toEqual(['china'])
    expect(formatRegionSelectionLabel(sel)).toBe('全国除港澳台')

    // Clicking provinces replaces country preset with multi-province combination
    sel = toggleProvinceSelection(sel, 'gx')
    sel = toggleProvinceSelection(sel, 'gd')
    sel = toggleProvinceSelection(sel, 'hb')
    expect(sel).toEqual(['gx', 'gd', 'hb'])
    expect(deriveComboKey(sel)).toBe('gd_gx_hb')
    expect(formatRegionSelectionLabel(sel)).toBe('广西 · 广东 · 湖北')
    expect(buildDefaultComboName(sel)).toBe('广西·广东·湖北')

    const savedCombos: SetipComboPreset[] = [
      { id: 'c1', name: '粤桂鄂', regions: ['gd', 'gx', 'hb'], comboKey: 'gd_gx_hb' },
    ]
    expect(findMatchingSavedCombo(savedCombos, ['hb', 'gx', 'gd'])?.id).toBe('c1')

    // Toggling off 'hb' removes it cleanly
    sel = toggleProvinceSelection(sel, 'hb')
    expect(sel).toEqual(['gx', 'gd'])

    expect(formatSetipCacheBadge(null)).toBe('未拉取')
    const readyCache: SetipListCacheStatus = {
      ready: true,
      fileCount: 36,
      comboCount: 2,
      totalBytes: 102400,
      combos: savedCombos,
      provinces: SETIP_PROVINCES,
    }
    expect(formatSetipCacheBadge(readyCache)).toBe('已缓存 38 项')
  })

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
