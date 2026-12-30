export type SkinId = 'obsidian' | 'daylight'

export interface SkinSpec {
  id: SkinId
  label: string
  isLight: boolean
  isGlass: boolean
  swatches: readonly [string, string, string]
}

export const THEME_STORAGE_KEY = 'gssh-theme'

export const BUILTIN_SKINS: readonly SkinSpec[] = [
  {
    id: 'obsidian',
    label: '深邃暗夜',
    isLight: false,
    isGlass: false,
    swatches: ['#0d1117', '#151b27', '#5b7cfa'],
  },
  {
    id: 'daylight',
    label: '清透浅色',
    isLight: true,
    isGlass: false,
    swatches: ['#f8fafc', '#ffffff', '#3b63f6'],
  },
] as const

export function normalizeSkinId(raw?: string | null): SkinId {
  const s = (raw ?? '').trim().toLowerCase()
  if (s === 'daylight' || s === 'light') {
    return 'daylight'
  }
  return 'obsidian'
}

export function getSkinSpec(raw?: string | null): SkinSpec {
  const id = normalizeSkinId(raw)
  return BUILTIN_SKINS.find((s) => s.id === id) ?? BUILTIN_SKINS[0]
}

export function getNextSkinId(current?: string | null): SkinId {
  return normalizeSkinId(current) === 'obsidian' ? 'daylight' : 'obsidian'
}

export function readStoredSkinId(): SkinId {
  try {
    if (typeof localStorage !== 'undefined') {
      return normalizeSkinId(localStorage.getItem(THEME_STORAGE_KEY))
    }
  } catch {
    /* ignore storage errors */
  }
  return 'obsidian'
}

export function applyDomSkin(raw?: string | null): SkinId {
  const spec = getSkinSpec(raw)
  if (typeof document !== 'undefined' && document.documentElement) {
    const root = document.documentElement
    root.dataset.theme = spec.id
    root.classList.toggle('dark', !spec.isLight)
    root.classList.toggle('light', spec.isLight)
    root.style.colorScheme = spec.isLight ? 'light' : 'dark'
  }
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(THEME_STORAGE_KEY, spec.id)
    }
  } catch {
    /* ignore storage errors */
  }
  return spec.id
}
