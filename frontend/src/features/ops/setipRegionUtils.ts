import type { SetipComboPreset, SetipListCacheStatus, SetipProvinceInfo } from '../../types'

export const SETIP_PROVINCES: SetipProvinceInfo[] = [
  { index: 1, code: '110000', name: '北京', short: 'bj' },
  { index: 2, code: '120000', name: '天津', short: 'tj' },
  { index: 3, code: '130000', name: '河北', short: 'he' },
  { index: 4, code: '140000', name: '山西', short: 'sx' },
  { index: 5, code: '150000', name: '内蒙古', short: 'nm' },
  { index: 6, code: '210000', name: '辽宁', short: 'ln' },
  { index: 7, code: '220000', name: '吉林', short: 'jl' },
  { index: 8, code: '230000', name: '黑龙江', short: 'hl' },
  { index: 9, code: '310000', name: '上海', short: 'sh' },
  { index: 10, code: '320000', name: '江苏', short: 'js' },
  { index: 11, code: '330000', name: '浙江', short: 'zj' },
  { index: 12, code: '340000', name: '安徽', short: 'ah' },
  { index: 13, code: '350000', name: '福建', short: 'fj' },
  { index: 14, code: '360000', name: '江西', short: 'jx' },
  { index: 15, code: '370000', name: '山东', short: 'sd' },
  { index: 16, code: '410000', name: '河南', short: 'ha' },
  { index: 17, code: '420000', name: '湖北', short: 'hb' },
  { index: 18, code: '430000', name: '湖南', short: 'hn' },
  { index: 19, code: '440000', name: '广东', short: 'gd' },
  { index: 20, code: '450000', name: '广西', short: 'gx' },
  { index: 21, code: '460000', name: '海南', short: 'hi' },
  { index: 22, code: '500000', name: '重庆', short: 'cq' },
  { index: 23, code: '510000', name: '四川', short: 'sc' },
  { index: 24, code: '520000', name: '贵州', short: 'gz' },
  { index: 25, code: '530000', name: '云南', short: 'yn' },
  { index: 26, code: '540000', name: '西藏', short: 'xz' },
  { index: 27, code: '610000', name: '陕西', short: 'sn' },
  { index: 28, code: '620000', name: '甘肃', short: 'gs' },
  { index: 29, code: '630000', name: '青海', short: 'qh' },
  { index: 30, code: '640000', name: '宁夏', short: 'nx' },
  { index: 31, code: '650000', name: '新疆', short: 'xj' },
  { index: 32, code: '710000', name: '台湾', short: 'tw' },
  { index: 33, code: '810000', name: '香港', short: 'hk' },
  { index: 34, code: '820000', name: '澳门', short: 'mo' },
]

const REGION_NAME_BY_SHORT: Record<string, string> = (() => {
  const m: Record<string, string> = {
    china: '全国除港澳台',
    cn: '全国',
  }
  for (const p of SETIP_PROVINCES) {
    m[p.short] = p.name
    m[p.code] = p.name
  }
  return m
})()

const PROVINCE_SHORT_SET = new Set(SETIP_PROVINCES.map((p) => p.short))

export function parseRegionTokens(raw: string): string[] {
  const parts = (raw || '')
    .split(/[,_\s;+，、；]+/)
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean)
  const seen = new Set<string>()
  const out: string[] = []
  for (const p of parts) {
    if (!seen.has(p)) {
      seen.add(p)
      out.push(p)
    }
  }
  return out
}

export function deriveComboKey(tokens: string[]): string {
  const uniq = Array.from(new Set(tokens.map((t) => t.trim().toLowerCase()).filter(Boolean)))
  uniq.sort()
  return uniq.join('_')
}

/**
 * Toggles a province short token (`bj`..`mo`) in the current selected region list.
 * Selecting a province automatically deselects whole-country presets (`china` / `cn`).
 */
export function toggleProvinceSelection(currentTokens: string[], provinceShort: string): string[] {
  const cleanShort = provinceShort.trim().toLowerCase()
  if (!PROVINCE_SHORT_SET.has(cleanShort)) return currentTokens
  const filtered = currentTokens.filter((t) => PROVINCE_SHORT_SET.has(t))
  if (filtered.includes(cleanShort)) {
    return filtered.filter((t) => t !== cleanShort)
  }
  return [...filtered, cleanShort]
}

export function selectCountryPreset(preset: 'china' | 'cn'): string[] {
  return [preset]
}

export function formatRegionSelectionLabel(tokensOrCsv: string[] | string): string {
  const tokens = Array.isArray(tokensOrCsv) ? tokensOrCsv : parseRegionTokens(tokensOrCsv)
  if (tokens.length === 0) return '未选择'
  return tokens.map((t) => REGION_NAME_BY_SHORT[t] || t).join(' · ')
}

export function buildDefaultComboName(tokens: string[]): string {
  const clean = tokens.filter((t) => PROVINCE_SHORT_SET.has(t))
  if (clean.length === 0) return ''
  const names = clean.slice(0, 4).map((t) => REGION_NAME_BY_SHORT[t] || t)
  return clean.length > 4 ? `${names.join('')}等${clean.length}地` : names.join('·')
}

export function formatSetipCacheBadge(status: SetipListCacheStatus | null | undefined): string {
  if (!status || !status.ready) return '未拉取'
  const total = (status.fileCount || 0) + (status.comboCount || 0)
  return `已缓存 ${total} 项`
}

export function formatSetipVersionTag(version?: string): string {
  const clean = (version || '').trim().replace(/^setip\s+/i, '').replace(/^v/i, '')
  return clean ? `v${clean}` : ''
}

export function formatSetipUpgradeBadge(
  needsScriptUpgrade?: boolean,
  localScriptVersion?: string
): string {
  if (!needsScriptUpgrade) return ''
  const vTag = formatSetipVersionTag(localScriptVersion)
  return vTag ? `可更新 ${vTag}` : '可更新'
}

export function findMatchingSavedCombo(
  combos: SetipComboPreset[],
  selectedTokens: string[]
): SetipComboPreset | undefined {
  if (!combos.length || selectedTokens.length < 2) return undefined
  const key = deriveComboKey(selectedTokens)
  return combos.find((c) => c.comboKey === key || deriveComboKey(c.regions || []) === key)
}
