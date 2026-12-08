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
  const rgbaMatch = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)/.exec(trimmed)
  if (rgbaMatch) {
    return [Number(rgbaMatch[1]), Number(rgbaMatch[2]), Number(rgbaMatch[3])]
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

describe('v2.4.0 4-skin architecture & xterm terminal palettes', () => {
  afterEach(() => {
    delete (globalThis as unknown as { document?: unknown }).document
    delete (globalThis as unknown as { localStorage?: unknown }).localStorage
  })

  it('registers all 4 built-in skins with strict minimalist labels and swatch previews', () => {
    expect(BUILTIN_SKINS.map((s) => s.id)).toEqual([
      'dark',
      'minimal_light',
      'apple_glass',
      'celadon_jade',
    ])
    expect(BUILTIN_SKINS.map((s) => s.label)).toEqual([
      '深空暗夜',
      '白灰极简',
      '苹果玻璃',
      '青花翠绿',
    ])
    expect(getSkinSpec('dark')).toMatchObject({ isLight: false, isGlass: false })
    expect(getSkinSpec('minimal_light')).toMatchObject({ isLight: true, isGlass: false })
    expect(getSkinSpec('apple_glass')).toMatchObject({ isLight: false, isGlass: true })
    expect(getSkinSpec('celadon_jade')).toMatchObject({ isLight: true, isGlass: false })
    expect(DEFAULT_SETTINGS.theme).toBe('dark')
  })

  it('normalizes legacy empty or unknown theme IDs cleanly to dark and cycles through all 4 skins', () => {
    expect(normalizeSkinId(undefined)).toBe('dark')
    expect(normalizeSkinId(null)).toBe('dark')
    expect(normalizeSkinId('')).toBe('dark')
    expect(normalizeSkinId('  UNKNOWN_THEME ')).toBe('dark')
    expect(normalizeSkinId(' MINIMAL_LIGHT ')).toBe('minimal_light')
    expect(normalizeSkinId('APPLE_GLASS')).toBe('apple_glass')
    expect(normalizeSkinId('celadon_jade')).toBe('celadon_jade')

    expect(getNextSkinId('dark')).toBe('minimal_light')
    expect(getNextSkinId('minimal_light')).toBe('apple_glass')
    expect(getNextSkinId('apple_glass')).toBe('celadon_jade')
    expect(getNextSkinId('celadon_jade')).toBe('dark')
    expect(getNextSkinId('invalid')).toBe('minimal_light')
  })

  it('syncs document.documentElement.dataset.theme, dark/light classes, colorScheme, and localStorage', () => {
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

    expect(applyDomSkin('celadon_jade')).toBe('celadon_jade')
    expect(rootEl.dataset.theme).toBe('celadon_jade')
    expect(rootEl.style.colorScheme).toBe('light')
    expect(classes.has('light')).toBe(true)
    expect(classes.has('dark')).toBe(false)
    expect(store.get(THEME_STORAGE_KEY)).toBe('celadon_jade')
    expect(readStoredSkinId()).toBe('celadon_jade')

    expect(applyDomSkin('apple_glass')).toBe('apple_glass')
    expect(rootEl.dataset.theme).toBe('apple_glass')
    expect(rootEl.style.colorScheme).toBe('dark')
    expect(classes.has('dark')).toBe(true)
    expect(classes.has('light')).toBe(false)
    expect(store.get(THEME_STORAGE_KEY)).toBe('apple_glass')
  })

  it('provides calibrated xterm ITheme palettes for all 4 skins with strong daylight contrast on light skins', () => {
    const dark = getTerminalTheme('dark')
    expect(dark.background).toBe('#0b0d12')
    expect(dark.foreground).toBe('#e6eaf5')
    expect(dark.cursor).toBe('#818cf8')

    const fallback = getTerminalTheme('legacy-invalid')
    expect(fallback).toEqual(dark)

    const light = getTerminalTheme('minimal_light')
    expect(light.background).toBe('#fafafc')
    expect(light.foreground).toBe('#1e293b')
    expect(light.cursor).toBe('#334155')

    const glass = getTerminalTheme('apple_glass')
    expect(glass.background).toBe('rgba(13, 21, 38, 0.78)')
    expect(glass.foreground).toBe('#f0f6ff')
    expect(glass.cursor).toBe('#0a84ff')

    const jade = getTerminalTheme('celadon_jade')
    expect(jade.background).toBe('#f2f8f5')
    expect(jade.foreground).toBe('#102a23')
    expect(jade.cursor).toBe('#0d9488')

    // Verify WCAG contrast >= 4.5:1 for foreground and core ANSI colors on both daylight terminal skins!
    for (const palette of [light, jade]) {
      const bg = palette.background!
      expect(contrastRatio(palette.foreground!, bg)).toBeGreaterThan(10)
      for (const ansiColor of [
        palette.red!,
        palette.green!,
        palette.yellow!,
        palette.blue!,
        palette.magenta!,
        palette.cyan!,
      ]) {
        expect(contrastRatio(ansiColor, bg)).toBeGreaterThanOrEqual(4.5)
      }
    }

    // Verify dark & apple_glass contrast >= 4.5:1 for foreground and core ANSI colors
    for (const palette of [dark, glass]) {
      const bg = palette.background!
      expect(contrastRatio(palette.foreground!, bg)).toBeGreaterThan(11)
      for (const ansiColor of [
        palette.red!,
        palette.green!,
        palette.yellow!,
        palette.blue!,
        palette.magenta!,
        palette.cyan!,
      ]) {
        expect(contrastRatio(ansiColor, bg)).toBeGreaterThanOrEqual(4.5)
      }
    }
  })
})
