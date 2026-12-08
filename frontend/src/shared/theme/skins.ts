export type SkinId = 'dark' | 'minimal_light' | 'apple_glass' | 'celadon_jade'

export interface SkinSpec {
  id: SkinId
  label: '深空暗夜' | '白灰极简' | '液态玻璃' | '青花翠绿'
  isLight: boolean
  isGlass: boolean
  swatches: readonly [string, string, string]
}

export const THEME_STORAGE_KEY = 'gssh-theme'

export const BUILTIN_SKINS: readonly SkinSpec[] = [
  {
    id: 'dark',
    label: '深空暗夜',
    isLight: false,
    isGlass: false,
    swatches: ['#0b0d12', '#141822', '#6366f1'],
  },
  {
    id: 'minimal_light',
    label: '白灰极简',
    isLight: true,
    isGlass: false,
    swatches: ['#f5f6f8', '#ffffff', '#18181b'],
  },
  {
    id: 'apple_glass',
    label: '液态玻璃',
    isLight: true,
    isGlass: true,
    swatches: ['#e8f3ff', '#ffffff', '#007aff'],
  },
  {
    id: 'celadon_jade',
    label: '青花翠绿',
    isLight: true,
    isGlass: false,
    swatches: ['#edf5f1', '#0d9488', '#1e40af'],
  },
] as const

const VALID_SKIN_IDS = new Set<string>(BUILTIN_SKINS.map((s) => s.id))

export function normalizeSkinId(raw?: string | null): SkinId {
  const cleaned = (raw ?? '').trim().toLowerCase()
  if (cleaned === 'liquid_glass') return 'apple_glass'
  return VALID_SKIN_IDS.has(cleaned) ? (cleaned as SkinId) : 'dark'
}

export function getSkinSpec(raw?: string | null): SkinSpec {
  const id = normalizeSkinId(raw)
  return BUILTIN_SKINS.find((s) => s.id === id) || BUILTIN_SKINS[0]
}

export function getNextSkinId(current?: string | null): SkinId {
  const curId = normalizeSkinId(current)
  const idx = BUILTIN_SKINS.findIndex((s) => s.id === curId)
  const nextIdx = idx < 0 ? 0 : (idx + 1) % BUILTIN_SKINS.length
  return BUILTIN_SKINS[nextIdx].id
}

export function readStoredSkinId(): SkinId {
  try {
    if (typeof localStorage !== 'undefined') {
      const saved = localStorage.getItem(THEME_STORAGE_KEY)
      if (saved) return normalizeSkinId(saved)
    }
  } catch {
    /* ignore storage errors */
  }
  if (typeof document !== 'undefined') {
    const domTheme = document.documentElement?.dataset?.theme
    if (domTheme) return normalizeSkinId(domTheme)
  }
  return 'dark'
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
