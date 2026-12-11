export type SkinId = 'jade_ice'

export interface SkinSpec {
  id: SkinId
  label: '如玉似冰'
  isLight: boolean
  isGlass: boolean
  swatches: readonly [string, string, string]
}

export const THEME_STORAGE_KEY = 'gssh-theme'

export const BUILTIN_SKINS: readonly SkinSpec[] = [
  {
    id: 'jade_ice',
    label: '如玉似冰',
    isLight: true,
    isGlass: false,
    swatches: ['#c6d0d2', '#d2dbdd', '#1a6e72'],
  },
] as const

export function normalizeSkinId(_raw?: string | null): SkinId {
  return 'jade_ice'
}

export function getSkinSpec(_raw?: string | null): SkinSpec {
  return BUILTIN_SKINS[0]
}

export function getNextSkinId(_current?: string | null): SkinId {
  return 'jade_ice'
}

export function readStoredSkinId(): SkinId {
  return 'jade_ice'
}

export function applyDomSkin(_raw?: string | null): SkinId {
  const spec = BUILTIN_SKINS[0]
  if (typeof document !== 'undefined' && document.documentElement) {
    const root = document.documentElement
    root.dataset.theme = spec.id
    root.classList.toggle('dark', false)
    root.classList.toggle('light', true)
    root.style.colorScheme = 'light'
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
