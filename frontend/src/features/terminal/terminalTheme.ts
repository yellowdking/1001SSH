import type { ITheme } from '@xterm/xterm'
import { isMacPlatform } from '../../shared/utils/errors'
import type { SkinId } from '../../shared/theme/skins'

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

export const JADE_ICE_TERM_THEME: ITheme = {
  background: '#ccd5d7',
  foreground: '#132024',
  cursor: '#1a6e72',
  cursorAccent: '#ccd5d7',
  selectionBackground: 'rgba(26, 110, 114, 0.22)',
  black: '#132024',
  red: '#a61b29',
  green: '#0f6349',
  yellow: '#7e4a08',
  blue: '#1b4e8a',
  magenta: '#66298a',
  cyan: '#115b69',
  white: '#3b4f55',
  brightBlack: '#4a6066',
  brightRed: '#8e1522',
  brightGreen: '#0b513b',
  brightYellow: '#6b3d06',
  brightBlue: '#153e70',
  brightMagenta: '#521e70',
  brightCyan: '#0c4954',
  brightWhite: '#0b1518',
}

export const ANTIGRAVITY_TERM_THEME: ITheme = JADE_ICE_TERM_THEME

export function getTerminalTheme(_themeId?: SkinId | string): ITheme {
  return { ...JADE_ICE_TERM_THEME }
}

export function base64ToUint8Array(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}
