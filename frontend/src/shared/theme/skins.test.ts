import { afterEach, describe, expect, it } from 'vitest'
import {
  applyDomSkin,
  BUILTIN_SKINS,
  getNextSkinId,
  getSkinSpec,
  normalizeSkinId,
  readStoredSkinId,
  THEME_STORAGE_KEY,
} from './skins'
import { getTerminalTheme } from '../../features/terminal/terminalTheme'
import { DEFAULT_SETTINGS } from '../../features/settings/useSettingsSlice'

function parseHexRgb(color: string): [number, number, number] {
  const trimmed = color.trim()
  const hexMatch = /^#([0-9a-fA-F]{6})$/.exec(trimmed)
  if (hexMatch) {
    const h = hexMatch[1]
    return [
      Number.parseInt(h.slice(0, 2), 16),
      Number.parseInt(h.slice(2, 4), 16),
      Number.parseInt(h.slice(4, 6), 16),
    ]
  }
  throw new Error(`Unsupported color string: ${color}`)
}

function srgbChannelToLinear(c: number): number {
  const s = c / 255
  return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4)
}

function relativeLuminance(color: string): number {
  const [r, g, b] = parseHexRgb(color)
  return (
    0.2126 * srgbChannelToLinear(r) +
    0.7152 * srgbChannelToLinear(g) +
    0.0722 * srgbChannelToLinear(b)
  )
}

function contrastRatio(c1: string, c2: string): number {
  const l1 = relativeLuminance(c1)
  const l2 = relativeLuminance(c2)
  const lighter = Math.max(l1, l2)
  const darker = Math.min(l1, l2)
  return (lighter + 0.05) / (darker + 0.05)
}

describe('unified jade_ice (如玉似冰) theme & xterm palette', () => {
  afterEach(() => {
    delete (globalThis as unknown as { document?: unknown }).document
    delete (globalThis as unknown as { localStorage?: unknown }).localStorage
  })

  it('registers unified jade_ice skin and defaults settings to jade_ice', () => {
    expect(BUILTIN_SKINS).toHaveLength(1)
    expect(BUILTIN_SKINS[0]).toEqual({
      id: 'jade_ice',
      label: '如玉似冰',
      isLight: true,
      isGlass: false,
      swatches: ['#c6d0d2', '#d2dbdd', '#1a6e72'],
    })
    expect(getSkinSpec('jade_ice')).toEqual(BUILTIN_SKINS[0])
    expect(DEFAULT_SETTINGS.theme).toBe('jade_ice')
  })

  it('normalizes all legacy/unknown theme IDs unconditionally to jade_ice', () => {
    for (const raw of [
      undefined,
      null,
      '',
      '   ',
      'dark',
      'minimal_light',
      'apple_glass',
      'liquid_glass',
      'celadon_jade',
      'UNKNOWN_THEME',
    ]) {
      expect(normalizeSkinId(raw)).toBe('jade_ice')
      expect(getNextSkinId(raw)).toBe('jade_ice')
    }
  })

  it('syncs document.documentElement.dataset.theme to jade_ice with light class and colorScheme', () => {
    const store = new Map<string, string>()
    ;(globalThis as unknown as { localStorage: Storage }).localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        store.set(k, v)
      },
      removeItem: (k: string) => {
        store.delete(k)
      },
      clear: () => store.clear(),
      key: () => null,
      length: 0,
    }

    const classes = new Set<string>(['dark'])
    const rootEl = {
      dataset: { theme: 'dark' } as Record<string, string>,
      style: { colorScheme: 'dark' },
      classList: {
        toggle: (cls: string, force?: boolean) => {
          const on = force ?? !classes.has(cls)
          if (on) classes.add(cls)
          else classes.delete(cls)
          return on
        },
      },
    }
    ;(globalThis as unknown as { document: unknown }).document = {
      documentElement: rootEl,
    }

    expect(applyDomSkin('dark')).toBe('jade_ice')
    expect(rootEl.dataset.theme).toBe('jade_ice')
    expect(rootEl.style.colorScheme).toBe('light')
    expect(classes.has('light')).toBe(true)
    expect(classes.has('dark')).toBe(false)
    expect(store.get(THEME_STORAGE_KEY)).toBe('jade_ice')
    expect(readStoredSkinId()).toBe('jade_ice')
  })

  it('provides glare-free jade_ice xterm ITheme palette with strong WCAG contrast', () => {
    const jadeIce = getTerminalTheme('jade_ice')
    expect(jadeIce.background).toBe('#ccd5d7')
    expect(jadeIce.foreground).toBe('#132024')
    expect(jadeIce.cursor).toBe('#1a6e72')
    expect(jadeIce.cursorAccent).toBe('#ccd5d7')
    expect(jadeIce.selectionBackground).toBe('rgba(26, 110, 114, 0.22)')
    expect(getTerminalTheme('dark')).toEqual(jadeIce)
    expect(getTerminalTheme('legacy-invalid')).toEqual(jadeIce)

    const bg = jadeIce.background!
    expect(contrastRatio(jadeIce.foreground!, bg)).toBeGreaterThanOrEqual(10)
    for (const ansiColor of [
      jadeIce.red!,
      jadeIce.green!,
      jadeIce.yellow!,
      jadeIce.blue!,
      jadeIce.magenta!,
      jadeIce.cyan!,
    ]) {
      expect(contrastRatio(ansiColor, bg)).toBeGreaterThanOrEqual(4.5)
    }
  })
})
