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
  background: '#fafafc',
  foreground: '#1e293b',
  cursor: '#334155',
  cursorAccent: '#fafafc',
  selectionBackground: 'rgba(15, 23, 42, 0.14)',
  black: '#0f172a',
  red: '#dc2626',
  green: '#15803d',
  yellow: '#b45309',
  blue: '#1d4ed8',
  magenta: '#7e22ce',
  cyan: '#0e7490',
  white: '#475569',
  brightBlack: '#64748b',
  brightRed: '#b91c1c',
  brightGreen: '#166534',
  brightYellow: '#92400e',
  brightBlue: '#1e40af',
  brightMagenta: '#6b21a8',
  brightCyan: '#155e75',
  brightWhite: '#0f172a',
}

export const APPLE_GLASS_TERM_THEME: ITheme = {
  background: 'rgba(246, 251, 255, 0.52)',
  foreground: '#0c1b33',
  cursor: '#007aff',
  cursorAccent: '#ffffff',
  selectionBackground: 'rgba(0, 122, 255, 0.20)',
  black: '#0c1b33',
  red: '#d70015',
  green: '#007d35',
  yellow: '#a05a00',
  blue: '#0062cc',
  magenta: '#8929ad',
  cyan: '#0071a4',
  white: '#3a5070',
  brightBlack: '#5c7394',
  brightRed: '#c9192b',
  brightGreen: '#00692c',
  brightYellow: '#8a4d00',
  brightBlue: '#007aff',
  brightMagenta: '#9f3ec2',
  brightCyan: '#0082bd',
  brightWhite: '#071224',
}

export const CELADON_JADE_TERM_THEME: ITheme = {
  background: '#f2f8f5',
  foreground: '#102a23',
  cursor: '#0d9488',
  cursorAccent: '#f2f8f5',
  selectionBackground: 'rgba(13, 148, 136, 0.18)',
  black: '#102a23',
  red: '#c81e1e',
  green: '#047857',
  yellow: '#b45309',
  blue: '#1e40af',
  magenta: '#6d28d9',
  cyan: '#0e7490',
  white: '#3b5e54',
  brightBlack: '#52796f',
  brightRed: '#b91c1c',
  brightGreen: '#065f46',
  brightYellow: '#92400e',
  brightBlue: '#1d4ed8',
  brightMagenta: '#5b21b6',
  brightCyan: '#155e75',
  brightWhite: '#0f2922',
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
