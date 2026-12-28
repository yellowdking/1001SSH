import { describe, expect, it } from 'vitest'
import type { SetipComboPreset, SetipListCacheStatus } from '../../types'
import {
  SETIP_PROVINCES,
  buildDefaultComboName,
  deriveComboKey,
  findMatchingSavedCombo,
  formatRegionSelectionLabel,
  formatSetipCacheBadge,
  selectCountryPreset,
  toggleProvinceSelection,
} from './setipRegionUtils'

describe('setipRegionUtils', () => {
  it('builds 31-province combinations, switches country preset cleanly, and formats setip cache badges', () => {
    expect(SETIP_PROVINCES).toHaveLength(31)
    expect(SETIP_PROVINCES[0].name).toBe('北京')
    expect(SETIP_PROVINCES[30].name).toBe('新疆')

    let sel = selectCountryPreset('china')
    expect(sel).toEqual(['china'])
    expect(formatRegionSelectionLabel(sel)).toBe('全国')

    // Clicking provinces replaces country preset with multi-province combination
    sel = toggleProvinceSelection(sel, 'gx')
    sel = toggleProvinceSelection(sel, 'gd')
    sel = toggleProvinceSelection(sel, 'hb')
    expect(sel).toEqual(['gx', 'gd', 'hb'])
    expect(deriveComboKey(sel)).toBe('gd_gx_hb')
    expect(formatRegionSelectionLabel(sel)).toBe('广西 · 广东 · 湖北')
    expect(buildDefaultComboName(sel)).toBe('广西·广东·湖北')

    const savedCombos: SetipComboPreset[] = [
      { id: 'c1', name: '粤桂鄂', regions: ['gd', 'gx', 'hb'], comboKey: 'gd_gx_hb' },
    ]
    expect(findMatchingSavedCombo(savedCombos, ['hb', 'gx', 'gd'])?.id).toBe('c1')

    // Toggling off 'hb' removes it cleanly
    sel = toggleProvinceSelection(sel, 'hb')
    expect(sel).toEqual(['gx', 'gd'])

    expect(formatSetipCacheBadge(null)).toBe('未拉取')
    const readyCache: SetipListCacheStatus = {
      ready: true,
      fileCount: 36,
      comboCount: 2,
      totalBytes: 102400,
      combos: savedCombos,
      provinces: SETIP_PROVINCES,
    }
    expect(formatSetipCacheBadge(readyCache)).toBe('已缓存 38 项')
  })
})
