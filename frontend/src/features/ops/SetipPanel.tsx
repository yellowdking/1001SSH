import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Loader2, Pause, Play, Plus, RefreshCw, Save, Trash2, Upload } from 'lucide-react'
import type {
  SessionInfo,
  SetipInspectResult,
  SetipListCacheStatus,
  SetipRuleSpec,
  SetipRunMode,
  SetipServerConfig,
} from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import {
  SETIP_PROVINCES,
  buildDefaultComboName,
  findMatchingSavedCombo,
  formatRegionSelectionLabel,
  formatSetipCacheBadge,
  formatSetipUpgradeBadge,
  formatSetipVersionTag,
  selectCountryPreset,
  toggleProvinceSelection,
} from './setipRegionUtils'
import { SetipLegacyUpgradeBar } from './SetipLegacyUpgradeBar'

interface Props {
  session: SessionInfo | null
  onToast: (msg: string, type?: 'info' | 'error') => void
}

const EMPTY_CONFIG = (serverId: string): SetipServerConfig => ({
  serverId,
  mode: 'local',
  rules: [],
  whitelistV4: '',
  whitelistV6: '',
  enableNpm: false,
  npmGroups: [],
  npmCfRealIp: false,
})

export const SetipPanel: React.FC<Props> = ({ session, onToast }) => {
  const sessionId = session?.sessionId || ''
  const serverId = session?.serverId || ''

  const [cacheStatus, setCacheStatus] = useState<SetipListCacheStatus | null>(null)
  const [inspectRes, setInspectRes] = useState<SetipInspectResult | null>(null)
  const [config, setConfig] = useState<SetipServerConfig>(() => EMPTY_CONFIG(serverId))
  const [selectedRegions, setSelectedRegions] = useState<string[]>(['china'])
  const [portInput, setPortInput] = useState('')
  const [comboNameInput, setComboNameInput] = useState('')
  const [busyAction, setBusyAction] = useState<string | null>(null)

  const mountedRef = useRef(true)
  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  const loadAll = useCallback(async () => {
    if (!serverId) return
    setBusyAction('load')
    try {
      const [cache, savedCfg] = await Promise.all([
        api.setipGetCacheStatus(),
        api.setipGetServerConfig(serverId),
      ])
      if (!mountedRef.current) return
      setCacheStatus(cache)
      let nextCfg: SetipServerConfig = {
        ...EMPTY_CONFIG(serverId),
        ...savedCfg,
        mode: savedCfg?.mode === 'server' ? 'server' : 'local',
        rules: savedCfg?.rules || [],
      }

      if (sessionId) {
        try {
          const remote = await api.setipInspect(sessionId, serverId)
          if (mountedRef.current && remote) {
            setInspectRes(remote)
            if (
              (remote.rules && remote.rules.length > 0) ||
              (remote.forwards && remote.forwards.length > 0) ||
              (remote.npmGroups && remote.npmGroups.length > 0)
            ) {
              const emptyLocalRules = nextCfg.rules.length === 0
              nextCfg = {
                ...nextCfg,
                mode: emptyLocalRules && remote.mode === 'server' ? 'server' : nextCfg.mode,
                rules: emptyLocalRules && remote.rules && remote.rules.length > 0 ? remote.rules : nextCfg.rules,
                forwards:
                  (!nextCfg.forwards || nextCfg.forwards.length === 0) && remote.forwards && remote.forwards.length > 0
                    ? remote.forwards
                    : nextCfg.forwards,
                npmGroups:
                  (!nextCfg.npmGroups || nextCfg.npmGroups.length === 0) && remote.npmGroups && remote.npmGroups.length > 0
                    ? remote.npmGroups
                    : nextCfg.npmGroups,
                whitelistV4: nextCfg.whitelistV4 || remote.whitelistV4 || '',
                whitelistV6: nextCfg.whitelistV6 || remote.whitelistV6 || '',
                enableNpm: emptyLocalRules ? (remote.enableNpm ?? nextCfg.enableNpm) : nextCfg.enableNpm,
                npmCfRealIp: remote.npmCfRealIp ?? nextCfg.npmCfRealIp,
              }
            }
          }
        } catch {
          /**/
        }
      }
      if (mountedRef.current) {
        setConfig(nextCfg)
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }, [sessionId, serverId, onToast])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  const provinces = useMemo(
    () => (cacheStatus?.provinces && cacheStatus.provinces.length === 34 ? cacheStatus.provinces : SETIP_PROVINCES),
    [cacheStatus?.provinces]
  )
  const combos = cacheStatus?.combos || []
  const matchedCombo = useMemo(
    () => findMatchingSavedCombo(combos, selectedRegions),
    [combos, selectedRegions]
  )

  const handleModeChange = (mode: SetipRunMode) => {
    setConfig((prev) => ({ ...prev, mode }))
  }

  const handleRefreshLists = async () => {
    if (busyAction) return
    setBusyAction('refreshLists')
    try {
      const status = await api.setipRefreshLists()
      if (mountedRef.current) {
        setCacheStatus(status)
        onToast('列表已更新')
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const handlePushLists = async () => {
    if (!sessionId || busyAction) return
    setBusyAction('pushLists')
    try {
      const updated = await api.setipPushLists(sessionId, serverId)
      const [cache, remote] = await Promise.all([
        api.setipGetCacheStatus(),
        api.setipInspect(sessionId, serverId).catch(() => null),
      ])
      if (mountedRef.current) {
        setConfig((prev) => ({ ...prev, ...updated }))
        setCacheStatus(cache)
        if (remote) setInspectRes(remote)
        onToast('已更新并推送')
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const handleTogglePause = async () => {
    if (!sessionId || !inspectRes?.installed || busyAction) return
    const nextPaused = !inspectRes.paused
    setBusyAction('pause')
    try {
      await api.setipTogglePause(sessionId, nextPaused)
      if (mountedRef.current) {
        setInspectRes((prev) => (prev ? { ...prev, paused: nextPaused } : prev))
        onToast(nextPaused ? '已暂停' : '已恢复')
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const handleSaveCombo = async () => {
    if (selectedRegions.length < 2 || busyAction) return
    const name = comboNameInput.trim() || buildDefaultComboName(selectedRegions)
    setBusyAction('saveCombo')
    try {
      await api.setipSaveCombo({
        name,
        regions: selectedRegions,
      })
      const status = await api.setipGetCacheStatus()
      if (mountedRef.current) {
        setCacheStatus(status)
        setComboNameInput('')
        onToast('组合已保存')
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const handleDeleteCombo = async (id: string) => {
    if (busyAction) return
    setBusyAction(`delCombo:${id}`)
    try {
      await api.setipDeleteCombo(id)
      const status = await api.setipGetCacheStatus()
      if (mountedRef.current) {
        setCacheStatus(status)
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const handleAddRule = () => {
    const cleanPorts = portInput.trim()
    if (!cleanPorts) {
      onToast('请输入端口', 'error')
      return
    }
    if (selectedRegions.length === 0) {
      onToast('请选择允许区域', 'error')
      return
    }
    const regionsStr = selectedRegions.join(',')
    const nextRule: SetipRuleSpec = {
      ports: cleanPorts,
      regions: regionsStr,
      enabled: true,
    }
    setConfig((prev) => ({
      ...prev,
      rules: [...prev.rules, nextRule],
    }))
    setPortInput('')
  }

  const handleToggleRule = (index: number) => {
    setConfig((prev) => ({
      ...prev,
      rules: prev.rules.map((r, idx) => (idx === index ? { ...r, enabled: !r.enabled } : r)),
    }))
  }

  const handleDeleteRule = (index: number) => {
    setConfig((prev) => ({
      ...prev,
      rules: prev.rules.filter((_, idx) => idx !== index),
    }))
  }

  const handleApply = async () => {
    if (!sessionId || busyAction) return
    setBusyAction('apply')
    try {
      const payload: SetipServerConfig = {
        ...config,
        serverId,
      }
      const updated = await api.setipApply(sessionId, payload)
      const [cache, remote] = await Promise.all([
        api.setipGetCacheStatus(),
        api.setipInspect(sessionId, serverId).catch(() => null),
      ])
      if (mountedRef.current) {
        setConfig(updated)
        setCacheStatus(cache)
        if (remote) setInspectRes(remote)
        onToast('配置已应用')
      }
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      if (mountedRef.current) setBusyAction(null)
    }
  }

  const isSelectedChina = selectedRegions.length === 1 && selectedRegions[0] === 'china'
  const isSelectedCn = selectedRegions.length === 1 && selectedRegions[0] === 'cn'
  const isProvinceMultiSelect =
    selectedRegions.length >= 2 &&
    !selectedRegions.includes('china') &&
    !selectedRegions.includes('cn')

  const versionTag = formatSetipVersionTag(
    inspectRes?.installed ? inspectRes.version : cacheStatus?.scriptVersion
  )
  const upgradeBadge = formatSetipUpgradeBadge(
    inspectRes?.needsScriptUpgrade,
    inspectRes?.localScriptVersion || cacheStatus?.scriptVersion
  )
  const needsPushHighlight = Boolean(inspectRes?.needsListPush || inspectRes?.needsScriptUpgrade)

  return (
    <div className="space-y-3.5 text-xs">
      {/* Legacy v1/v2 -> v3 Upgrade Helper (Windows only) */}
      {inspectRes?.legacyDetected && sessionId && (
        <SetipLegacyUpgradeBar
          sessionId={sessionId}
          serverId={serverId}
          inspectRes={inspectRes}
          onUpgraded={loadAll}
          onToast={onToast}
        />
      )}

      {/* Top Mode & Local List Sync Row */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex bg-ag-panel border border-ag-border rounded-lg p-0.5">
            {(
              [
                { id: 'local', label: '本地拉取' },
                { id: 'server', label: '服务器运行' },
              ] as { id: SetipRunMode; label: string }[]
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => handleModeChange(opt.id)}
                className={`px-2.5 py-1 rounded-md text-xs font-medium transition ${
                  config.mode === opt.id
                    ? 'bg-indigo-500/25 text-indigo-200'
                    : 'text-ag-muted hover:text-ag-text'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {versionTag && (
            <span className="px-2 py-0.5 rounded-md border border-ag-border bg-ag-elevated font-mono text-[11px] text-ag-muted">
              {versionTag}
            </span>
          )}

          {upgradeBadge && (
            <span className="px-2 py-0.5 rounded-md border border-amber-500/40 bg-amber-500/15 font-mono text-[11px] font-medium text-amber-200">
              {upgradeBadge}
            </span>
          )}

          {config.mode === 'local' && (
            <span
              className={`px-2 py-0.5 rounded-md border text-[11px] font-medium ${
                cacheStatus?.ready
                  ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300'
                  : 'bg-ag-elevated border-ag-border text-ag-muted'
              }`}
            >
              {formatSetipCacheBadge(cacheStatus)}
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5">
          {config.mode === 'local' && (
            <>
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => void handleRefreshLists()}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text transition disabled:opacity-45"
              >
                <RefreshCw className={`w-3 h-3 ${busyAction === 'refreshLists' ? 'animate-spin' : ''}`} />
                更新列表
              </button>
              <button
                type="button"
                disabled={Boolean(busyAction) || !sessionId}
                onClick={() => void handlePushLists()}
                className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border transition disabled:opacity-45 ${
                  needsPushHighlight
                    ? 'bg-amber-500/20 hover:bg-amber-500/30 border-amber-500/45 text-amber-100 font-medium'
                    : 'bg-cyan-500/15 hover:bg-cyan-500/25 border-cyan-500/35 text-cyan-200'
                }`}
              >
                {busyAction === 'pushLists' ? (
                  <Loader2 className="w-3 h-3 animate-spin" />
                ) : (
                  <Upload className="w-3 h-3" />
                )}
                更新并推送
              </button>
            </>
          )}

          {inspectRes?.installed && (
            <button
              type="button"
              disabled={Boolean(busyAction)}
              onClick={() => void handleTogglePause()}
              className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border transition disabled:opacity-45 ${
                inspectRes.paused
                  ? 'bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-500/35 text-emerald-200'
                  : 'bg-amber-500/15 hover:bg-amber-500/25 border-amber-500/35 text-amber-200'
              }`}
            >
              {inspectRes.paused ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
              {inspectRes.paused ? '恢复' : '暂停'}
            </button>
          )}
        </div>
      </div>

      {/* Region Selector: Presets + Saved Combos + 34-Province Grid */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-ag-muted mr-1">允许区域</span>
            <button
              type="button"
              onClick={() => setSelectedRegions(selectCountryPreset('china'))}
              className={`px-2.5 py-1 rounded-md border text-xs font-medium transition ${
                isSelectedChina
                  ? 'bg-indigo-500/25 border-indigo-400/60 text-indigo-200'
                  : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text'
              }`}
            >
              全国除港澳台
            </button>
            <button
              type="button"
              onClick={() => setSelectedRegions(selectCountryPreset('cn'))}
              className={`px-2.5 py-1 rounded-md border text-xs font-medium transition ${
                isSelectedCn
                  ? 'bg-indigo-500/25 border-indigo-400/60 text-indigo-200'
                  : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text'
              }`}
            >
              全国
            </button>

            {combos.map((cb) => {
              const isMatched = matchedCombo?.id === cb.id
              return (
                <span
                  key={cb.id}
                  className={`inline-flex items-center rounded-md border text-xs transition ${
                    isMatched
                      ? 'bg-cyan-500/20 border-cyan-400/60 text-cyan-200'
                      : 'bg-ag-panel border-ag-border text-ag-muted hover:text-ag-text'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedRegions([...(cb.regions || [])])}
                    className="px-2 py-0.5 font-medium"
                  >
                    {cb.name}
                  </button>
                  <button
                    type="button"
                    aria-label={`删除组合 ${cb.name}`}
                    disabled={Boolean(busyAction)}
                    onClick={() => void handleDeleteCombo(cb.id)}
                    className="px-1.5 py-0.5 text-ag-subtle hover:text-rose-300 transition"
                  >
                    ×
                  </button>
                </span>
              )
            })}
          </div>

          {selectedRegions.length > 0 && (
            <button
              type="button"
              onClick={() => setSelectedRegions([])}
              className="text-[11px] text-ag-subtle hover:text-ag-muted transition"
            >
              清空
            </button>
          )}
        </div>

        {/* 34-Province Multi-Select Grid */}
        <div className="grid grid-cols-6 sm:grid-cols-9 gap-1.5 pt-0.5">
          {provinces.map((p) => {
            const active = selectedRegions.includes(p.short)
            return (
              <button
                key={p.short}
                type="button"
                onClick={() => setSelectedRegions((prev) => toggleProvinceSelection(prev, p.short))}
                className={`py-1 px-1.5 rounded-md border text-[11px] font-medium truncate transition ${
                  active
                    ? 'bg-indigo-500/25 border-indigo-400/60 text-indigo-100'
                    : 'bg-ag-panel border-ag-border/80 text-ag-muted hover:text-ag-text hover:border-ag-borderStrong'
                }`}
              >
                {p.name}
              </button>
            )
          })}
        </div>

        {/* Selected Region Summary & Save Combination */}
        <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-ag-border/50">
          <div className="text-[11px] text-ag-muted truncate">
            已选：<span className="text-ag-text font-medium">{formatRegionSelectionLabel(selectedRegions)}</span>
          </div>

          {isProvinceMultiSelect && !matchedCombo && (
            <div className="flex items-center gap-1.5">
              <input
                type="text"
                value={comboNameInput}
                onChange={(e) => setComboNameInput(e.target.value)}
                placeholder="组合名称"
                className="w-28 rounded-md bg-ag-panel border border-ag-border px-2 py-1 text-xs text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-indigo-500/60"
              />
              <button
                type="button"
                disabled={Boolean(busyAction)}
                onClick={() => void handleSaveCombo()}
                className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/40 text-indigo-200 text-[11px] font-medium transition disabled:opacity-45"
              >
                <Save className="w-3 h-3" />
                保存组合
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Port Restriction Rules Editor */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-2.5">
        <div className="flex items-center gap-2">
          <input
            type="text"
            value={portInput}
            onChange={(e) => setPortInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault()
                handleAddRule()
              }
            }}
            placeholder="端口 (80,443 或 50000-50010)"
            className="flex-1 rounded-lg bg-ag-panel border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-indigo-500/60"
          />
          <button
            type="button"
            onClick={handleAddRule}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-500/40 text-indigo-200 text-xs font-medium shrink-0 transition"
          >
            <Plus className="w-3.5 h-3.5" />
            添加规则
          </button>
        </div>

        {config.rules.length === 0 ? (
          <div className="py-4 text-center text-xs text-ag-subtle">暂无规则</div>
        ) : (
          <div className="divide-y divide-ag-border/50 border border-ag-border/60 rounded-lg overflow-hidden">
            {config.rules.map((rule, idx) => (
              <div
                key={`${rule.ports}-${rule.regions}-${idx}`}
                className="px-3 py-2 bg-ag-panel flex items-center justify-between gap-2"
              >
                <div className="min-w-0 flex items-center gap-2.5">
                  <input
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() => handleToggleRule(idx)}
                    className="w-3.5 h-3.5 accent-indigo-500 shrink-0 cursor-pointer"
                  />
                  <span className={`font-mono font-semibold ${rule.enabled ? 'text-ag-text' : 'text-ag-subtle line-through'}`}>
                    {rule.ports}
                  </span>
                  <span className="text-ag-muted truncate">
                    {formatRegionSelectionLabel(rule.regions)}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => handleDeleteRule(idx)}
                  aria-label="删除规则"
                  className="p-1 rounded hover:bg-rose-500/15 text-ag-subtle hover:text-rose-300 transition shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Optional Whitelist & NPM Rules + Primary Apply Button */}
      <div className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-center">
          <div>
            <label className="block text-[11px] text-ag-muted mb-1">白名单</label>
            <input
              type="text"
              value={config.whitelistV4 || ''}
              onChange={(e) => setConfig((prev) => ({ ...prev, whitelistV4: e.target.value }))}
              placeholder="1.2.3.4 10.0.0.0/8"
              className="w-full rounded-lg bg-ag-panel border border-ag-border px-2.5 py-1.5 text-xs font-mono text-ag-text placeholder:text-ag-subtle focus:outline-none focus:border-indigo-500/60"
            />
          </div>

          <div className="flex items-center gap-4 pt-3 sm:pt-4">
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(config.enableNpm)}
                onChange={(e) => setConfig((prev) => ({ ...prev, enableNpm: e.target.checked }))}
                className="w-3.5 h-3.5 accent-indigo-500"
              />
              <span className="text-xs text-ag-text">NPM 规则</span>
            </label>
          </div>
        </div>

        <div className="flex justify-end pt-1">
          <button
            type="button"
            disabled={Boolean(busyAction) || !sessionId}
            onClick={() => void handleApply()}
            className="ag-btn-primary inline-flex items-center gap-1.5 disabled:opacity-45"
          >
            {busyAction === 'apply' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            应用配置
          </button>
        </div>
      </div>
    </div>
  )
}
