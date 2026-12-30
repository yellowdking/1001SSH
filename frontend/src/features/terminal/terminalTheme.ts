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

export const OBSIDIAN_TERM_THEME: ITheme = {
  background: '#0d1117',
  foreground: '#e6edf7',
  cursor: '#60a5fa',
  cursorAccent: '#0d1117',
  selectionBackground: 'rgba(91, 124, 250, 0.30)',
  black: '#1f2937',
  red: '#fb7185',
  green: '#34d399',
  yellow: '#fbbf24',
  blue: '#60a5fa',
  magenta: '#c084fc',
  cyan: '#22d3ee',
  white: '#cbd5e1',
  brightBlack: '#64748b',
  brightRed: '#fda4af',
  brightGreen: '#6ee7b7',
  brightYellow: '#fde047',
  brightBlue: '#93c5fd',
  brightMagenta: '#d8b4fe',
  brightCyan: '#67e8f9',
  brightWhite: '#f8fafc',
}

export const DAYLIGHT_TERM_THEME: ITheme = {
  background: '#fafbfd',
  foreground: '#111827',
  cursor: '#3b63f6',
  cursorAccent: '#fafbfd',
  selectionBackground: 'rgba(59, 99, 246, 0.18)',
  black: '#111827',
  red: '#b91c1c',
  green: '#047857',
  yellow: '#a16207',
  blue: '#1d4ed8',
  magenta: '#7e22ce',
  cyan: '#0e7490',
  white: '#475569',
  brightBlack: '#64748b',
  brightRed: '#991b1b',
  brightGreen: '#065f46',
  brightYellow: '#854d0e',
  brightBlue: '#1e40af',
  brightMagenta: '#6b21a8',
  brightCyan: '#155e75',
  brightWhite: '#0f172a',
}

export function getTerminalTheme(themeId?: SkinId | string): ITheme {
  return normalizeSkinId(themeId) === 'daylight'
    ? { ...DAYLIGHT_TERM_THEME }
    : { ...OBSIDIAN_TERM_THEME }
}

export function base64ToUint8Array(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
