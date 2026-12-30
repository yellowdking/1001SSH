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

describe('obsidian & daylight themes and xterm palettes', () => {
  afterEach(() => {
    delete (globalThis as unknown as { document?: unknown }).document
    delete (globalThis as unknown as { localStorage?: unknown }).localStorage
  })

  it('registers obsidian (default) and daylight skins', () => {
    expect(BUILTIN_SKINS).toHaveLength(2)
    expect(BUILTIN_SKINS[0].id).toBe('obsidian')
    expect(BUILTIN_SKINS[0].isLight).toBe(false)
    expect(BUILTIN_SKINS[1].id).toBe('daylight')
    expect(BUILTIN_SKINS[1].isLight).toBe(true)
    expect(getSkinSpec('daylight')).toEqual(BUILTIN_SKINS[1])
    expect(DEFAULT_SETTINGS.theme).toBe('obsidian')
  })

  it('normalizes legacy/unknown theme IDs cleanly', () => {
    expect(normalizeSkinId('daylight')).toBe('daylight')
    expect(normalizeSkinId('  LIGHT ')).toBe('daylight')
    for (const raw of [undefined, null, '', '   ', 'obsidian', 'dark', 'jade_ice', 'minimal_light', 'UNKNOWN']) {
      expect(normalizeSkinId(raw)).toBe('obsidian')
    }
    expect(getNextSkinId('obsidian')).toBe('daylight')
    expect(getNextSkinId('daylight')).toBe('obsidian')
  })

  it('syncs document dataset, classList, colorScheme, and localStorage for both themes', () => {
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

    const classes = new Set<string>()
    const rootEl = {
      dataset: {} as Record<string, string>,
      style: { colorScheme: '' },
      classList: {
        toggle: (cls: string, force?: boolean) => {
          const on = force ?? !classes.has(cls)
          if (on) classes.add(cls)
          else classes.delete(cls)
          return on
        },
      },
    }
    ;(globalThis as unknown as { document: unknown }).document = { documentElement: rootEl }

    expect(applyDomSkin('obsidian')).toBe('obsidian')
    expect(rootEl.dataset.theme).toBe('obsidian')
    expect(rootEl.style.colorScheme).toBe('dark')
    expect(classes.has('dark')).toBe(true)
    expect(classes.has('light')).toBe(false)
    expect(store.get(THEME_STORAGE_KEY)).toBe('obsidian')
    expect(readStoredSkinId()).toBe('obsidian')

    expect(applyDomSkin('daylight')).toBe('daylight')
    expect(rootEl.dataset.theme).toBe('daylight')
    expect(rootEl.style.colorScheme).toBe('light')
    expect(classes.has('light')).toBe(true)
    expect(classes.has('dark')).toBe(false)
    expect(readStoredSkinId()).toBe('daylight')
  })

  it('provides WCAG AA+ contrast for both obsidian and daylight xterm palettes', () => {
    for (const themeId of ['obsidian', 'daylight'] as const) {
      const palette = getTerminalTheme(themeId)
      const bg = palette.background!
      expect(contrastRatio(palette.foreground!, bg)).toBeGreaterThanOrEqual(10)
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
    expect(getTerminalTheme('legacy-invalid')).toEqual(getTerminalTheme('obsidian'))
  })
})
