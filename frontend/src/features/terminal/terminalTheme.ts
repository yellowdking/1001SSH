import type { ITheme } from '@xterm/xterm'
import { isMacPlatform } from '../../shared/utils/errors'
import { normalizeSkinId, type SkinId } from '../../shared/theme/skins'

export const MAC_TERMINAL_FONT = '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "JetBrains Mono", "Consolas", "Courier New", monospace'
export const WIN_TERMINAL_FONT = '"Cascadia Mono", "JetBrains Mono", "Consolas", "SF Mono", "Menlo", monospace'
export const DEFAULT_TERMINAL_FONT = isMacPlatform() ? MAC_TERMINAL_FONT : WIN_TERMINAL_FONT

const LEGACY_MAC_FIRST_DEFAULTS = new Set([
  '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "JetBrains Mono", "Consolas", monospace',
  '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "JetBrains Mono", "Consolas", "Courier New", monospace',
  '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "Consolas", "Courier New", monospace',
])

export function resolveTerminalFontFamily(configured?: string, isMac = isMacPlatform()): string {
  const trimmed = configured?.trim() ?? ''
  if (!trimmed) {
    return isMac ? MAC_TERMINAL_FONT : WIN_TERMINAL_FONT
  }
  if (!isMac && LEGACY_MAC_FIRST_DEFAULTS.has(trimmed)) {
    return WIN_TERMINAL_FONT
  }
  return trimmed
}

export const DARK_TERM_THEME: ITheme = {
  background: '#0b0d12',
  foreground: '#e6eaf5',
  cursor: '#818cf8',
  cursorAccent: '#0b0d12',
  selectionBackground: 'rgba(99, 102, 241, 0.35)',
  black: '#1a1f2e',
  red: '#fb7185',
  green: '#4ade80',
  yellow: '#fbbf24',
  blue: '#60a5fa',
  magenta: '#c084fc',
  cyan: '#38bdf8',
  white: '#e2e8f0',
  brightBlack: '#525d78',
  brightRed: '#fda4af',
  brightGreen: '#86efac',
  brightYellow: '#fde047',
  brightBlue: '#93c5fd',
  brightMagenta: '#d8b4fe',
  brightCyan: '#7dd3fc',
  brightWhite: '#ffffff',
}

export const MINIMAL_LIGHT_TERM_THEME: ITheme = {
  background: '#d4d9e1',
  foreground: '#151d28',
  cursor: '#334155',
  cursorAccent: '#d4d9e1',
  selectionBackground: 'rgba(15, 23, 42, 0.16)',
  black: '#0f172a',
  red: '#b91c1c',
  green: '#166534',
  yellow: '#854d0e',
  blue: '#1d4ed8',
  magenta: '#6b21a8',
  cyan: '#155e75',
  white: '#334155',
  brightBlack: '#475569',
  brightRed: '#991b1b',
  brightGreen: '#14532d',
  brightYellow: '#713f12',
  brightBlue: '#1e40af',
  brightMagenta: '#581c87',
  brightCyan: '#164e63',
  brightWhite: '#0f172a',
}

export const APPLE_GLASS_TERM_THEME: ITheme = {
  background: 'rgba(196, 205, 217, 0.50)',
  foreground: '#101a29',
  cursor: '#0b63ce',
  cursorAccent: '#e6ecf3',
  selectionBackground: 'rgba(11, 99, 206, 0.22)',
  black: '#101a29',
  red: '#9f1222',
  green: '#065f32',
  yellow: '#783f04',
  blue: '#084a9e',
  magenta: '#6b1d8c',
  cyan: '#075378',
  white: '#2d3e56',
  brightBlack: '#425673',
  brightRed: '#881320',
  brightGreen: '#064e29',
  brightYellow: '#663503',
  brightBlue: '#0b63ce',
  brightMagenta: '#7e22ce',
  brightCyan: '#0369a1',
  brightWhite: '#071224',
}

export const CELADON_JADE_TERM_THEME: ITheme = {
  background: '#cad7d1',
  foreground: '#10241e',
  cursor: '#0d9488',
  cursorAccent: '#cad7d1',
  selectionBackground: 'rgba(13, 148, 136, 0.20)',
  black: '#10241e',
  red: '#a81818',
  green: '#065f46',
  yellow: '#854d0e',
  blue: '#1e40af',
  magenta: '#6d28d9',
  cyan: '#155e75',
  white: '#2f5248',
  brightBlack: '#426a5e',
  brightRed: '#991b1b',
  brightGreen: '#064e3b',
  brightYellow: '#713f12',
  brightBlue: '#1d4ed8',
  brightMagenta: '#5b21b6',
  brightCyan: '#164e63',
  brightWhite: '#0c1f19',
}

export const ANTIGRAVITY_TERM_THEME: ITheme = DARK_TERM_THEME

const TERMINAL_THEMES: Record<SkinId, ITheme> = {
  dark: DARK_TERM_THEME,
  minimal_light: MINIMAL_LIGHT_TERM_THEME,
  apple_glass: APPLE_GLASS_TERM_THEME,
  celadon_jade: CELADON_JADE_TERM_THEME,
}

export function getTerminalTheme(themeId?: string): ITheme {
  const skinId = normalizeSkinId(themeId)
  return { ...TERMINAL_THEMES[skinId] }
}

export function base64ToUint8Array(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
