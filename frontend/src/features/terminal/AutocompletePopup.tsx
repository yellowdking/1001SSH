import React from 'react'
import { FileText, Folder, Loader2, RefreshCw, Shield, Sparkles, X } from 'lucide-react'
import type {
  CompletionItem,
  ComposeUpdateProgressEvent,
  ComposeUpdatePrompt,
  SetipSyncPromptEvent,
} from '../../types'
import {
  MAX_AUTOCOMPLETE_SUGGESTIONS,
  computeGhostCompletionPreview,
  resolveCompletionCategoryBadge,
  resolveHighlightMatchLength,
  type CompletionBadgeCategory,
} from './autocomplete'
import { formatComposePromptSummary, formatSetipSyncPromptLabel } from './useSessionPrompts'
import { formatDockerDate, formatDockerImageName } from '../ops/dockerFormat'

interface Props {
  suggestions: CompletionItem[]
  selectedIdx: number
  inputLine?: string
  onSelectIndex: (idx: number) => void
  onApply: (item: CompletionItem) => void
  composePrompt?: ComposeUpdatePrompt | null
  composeProgress?: ComposeUpdateProgressEvent | null
  onRunComposeUpdate?: (mode: 'direct' | 'proxy') => void
  onDismissComposePrompt?: () => void
  setipPrompt?: SetipSyncPromptEvent | null
  setipSyncing?: boolean
  onSyncSetipLists?: () => void
  onDismissSetipPrompt?: () => void
}

const HIDE_DESC = new Set(['dir', 'file', 'history', 'history_local'])

function getBadgeStyle(
  category: CompletionBadgeCategory
): { label: CompletionBadgeCategory; cls: string; icon?: React.ReactNode } {
  switch (category) {
    case '目录':
      return {
        label: '目录',
        cls: 'bg-sky-500/20 text-sky-300 border-sky-500/35',
        icon: <Folder className="w-2.5 h-2.5 pointer-events-none" />,
      }
    case '文件':
      return {
        label: '文件',
        cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/35',
        icon: <FileText className="w-2.5 h-2.5 pointer-events-none" />,
      }
    case '容器':
    case '镜像':
    case '编排':
      return { label: category, cls: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/35' }
    case '服务':
    case '端口':
      return { label: category, cls: 'bg-teal-500/20 text-teal-300 border-teal-500/35' }
    case '分支':
    case '会话':
      return { label: category, cls: 'bg-fuchsia-500/20 text-fuchsia-300 border-fuchsia-500/35' }
    case '区域':
      return { label: '区域', cls: 'bg-amber-500/20 text-amber-300 border-amber-500/35' }
    case '参数':
      return { label: '参数', cls: 'bg-amber-500/20 text-amber-300 border-amber-500/35' }
    case '快捷':
      return { label: '快捷', cls: 'bg-violet-500/20 text-violet-300 border-violet-500/35' }
    case '远端命令':
      return { label: '远端命令', cls: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/35' }
    case '本机历史':
      return { label: '本机历史', cls: 'bg-slate-500/20 text-slate-300 border-slate-400/30' }
    case '历史':
      return { label: '历史', cls: 'bg-slate-500/15 text-slate-300 border-slate-400/25' }
    default:
      return { label: '命令', cls: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/35' }
  }
}

function renderHighlighted(command: string, matchLen: number) {
  if (matchLen > 0) {
    const n = Math.min(matchLen, command.length)
    return (
      <>
        <span className="pointer-events-none text-cyan-400 font-bold">{command.slice(0, n)}</span>
        <span className="pointer-events-none text-ag-text">{command.slice(n)}</span>
      </>
    )
  }
  return <span className="pointer-events-none text-ag-text">{command}</span>
}

export const AutocompletePopup: React.FC<Props> = ({
  suggestions,
  selectedIdx,
  inputLine,
  onSelectIndex,
  onApply,
  composePrompt = null,
  composeProgress = null,
  onRunComposeUpdate,
  onDismissComposePrompt,
  setipPrompt = null,
  setipSyncing = false,
  onSyncSetipLists,
  onDismissSetipPrompt,
}) => {
  const visible = suggestions.slice(0, MAX_AUTOCOMPLETE_SUGGESTIONS)

  // 1) Active Compose / Docker Proxy update progress bar occupies the slot with top priority when running
  if (composeProgress) {
    const pct = Math.max(0, Math.min(100, composeProgress.percent || 0))
    const isErr = composeProgress.stage === 'error' || Boolean(composeProgress.error)
    return (
      <div className="pointer-events-auto absolute top-2 right-3 z-30 max-w-[min(420px,calc(100%-1.5rem))] rounded-xl bg-ag-panel/95 backdrop-blur-md border border-cyan-500/35 shadow-ag px-3 py-2 select-none">
        <div className="flex items-center justify-between gap-3 text-xs">
          <span className="flex items-center gap-1.5 text-ag-text font-medium truncate">
            {!composeProgress.done && <Loader2 className="w-3.5 h-3.5 text-cyan-400 animate-spin shrink-0" />}
            <span className={isErr ? 'text-rose-300 truncate' : 'text-cyan-200 truncate'}>
              {composeProgress.message || '处理中...'}
            </span>
          </span>
          {pct > 0 && !isErr && (
            <span className="font-mono text-[11px] text-cyan-300 shrink-0">{pct}%</span>
          )}
        </div>
        {!isErr && (
          <div className="mt-1.5 h-1 w-full rounded-full bg-ag-border/70 overflow-hidden">
            <div
              className="h-full bg-cyan-400 transition-all duration-200"
              style={{ width: `${Math.max(4, pct)}%` }}
            />
          </div>
        )}
      </div>
    )
  }

  // 2) Active Smart Autocomplete suggestions (up to 8) + inline ghost completion preview
  if (visible.length > 0) {
    const chosen = visible[selectedIdx] || visible[0]
    const ghost = computeGhostCompletionPreview(inputLine, chosen)

    return (
      <div className="pointer-events-auto absolute top-2 right-3 z-30 w-[min(372px,calc(100%-1.5rem))] max-w-[calc(100%-1.5rem)] max-h-[calc(100%-1rem)] flex flex-col rounded-xl bg-ag-panel/95 backdrop-blur-md border border-indigo-500/35 shadow-ag overflow-hidden select-none">
        <div className="shrink-0 px-2.5 py-1 bg-ag-sidebar/95 border-b border-ag-border/80 flex items-center justify-between gap-2 text-[10px] text-ag-muted">
          <span className="flex items-center gap-1 text-indigo-300 font-medium shrink-0">
            <Sparkles className="w-3 h-3 shrink-0" />
            智能补齐
          </span>
          <span className="text-ag-subtle shrink-0">↑↓ · Tab · Esc</span>
        </div>
        {ghost.ghost && (
          <div
            data-testid="autocomplete-ghost-preview"
            className="shrink-0 px-3 py-1 bg-ag-elevated/90 border-b border-ag-border/60 font-mono text-[11px] truncate flex items-center justify-between gap-2"
          >
            <span className="truncate min-w-0">
              <span className="text-ag-text">{ghost.typed}</span>
              <span className="text-indigo-300/60">{ghost.ghost}</span>
            </span>
            <span className="text-[10px] px-1 py-0.2 rounded bg-indigo-500/15 text-indigo-300 border border-indigo-500/25 shrink-0">
              Tab
            </span>
          </div>
        )}
        <div className="overflow-y-auto min-h-0 divide-y divide-ag-border/35">
          {visible.map((item, idx) => {
            const isSelected = idx === selectedIdx
            const badge = getBadgeStyle(resolveCompletionCategoryBadge(item))
            const matchLen = resolveHighlightMatchLength(item.command, item.source, inputLine)
            const showDesc = Boolean(item.description) && !HIDE_DESC.has(item.source)

            return (
              <button
                key={`${item.source}-${item.command}-${idx}`}
                type="button"
                onMouseDown={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                  onApply(item)
                }}
                onClick={(e) => {
                  e.preventDefault()
                  e.stopPropagation()
                }}
                onMouseEnter={() => onSelectIndex(idx)}
                className={`w-full min-h-[32px] py-1 px-3 text-left flex items-center justify-between gap-2 cursor-pointer select-none transition ${
                  isSelected ? 'bg-indigo-500/[0.22]' : 'hover:bg-ag-hover/70'
                }`}
              >
                <span className="pointer-events-none font-mono text-[12px] font-medium truncate min-w-0 flex-1">
                  {renderHighlighted(item.command, matchLen)}
                </span>
                <div className="pointer-events-none flex items-center gap-1.5 shrink-0">
                  {showDesc && (
                    <span className="pointer-events-none text-[10px] text-ag-muted truncate max-w-[116px]">
                      {item.description}
                    </span>
                  )}
                  <span className={`pointer-events-none inline-flex items-center gap-0.5 text-[10px] leading-none px-1.5 py-0.5 rounded border shrink-0 font-medium ${badge.cls}`}>
                    {badge.icon}
                    {badge.label}
                  </span>
                </div>
              </button>
            )
          })}
        </div>
      </div>
    )
  }

  // 3) Compose Folder Update Bar right in the Smart Autocomplete slot when idle inside compose folder
  if (composePrompt && composePrompt.images.length > 0) {
    const { primaryImage, extraCount } = formatComposePromptSummary(composePrompt)
    const firstImg = composePrompt.images[0]
    const localDate = formatDockerDate(firstImg?.localCreated)
    const remoteDate = formatDockerDate(firstImg?.remoteCreated)
    const dateRange = localDate && remoteDate ? `${localDate} → ${remoteDate}` : remoteDate ? `最新 ${remoteDate}` : ''
    return (
      <div
        data-testid="compose-update-bar"
        className="pointer-events-auto absolute top-2 right-3 z-30 max-w-[calc(100%-1.5rem)] rounded-xl bg-ag-panel/95 backdrop-blur-md border border-cyan-500/40 shadow-ag px-3 py-1.5 flex items-center gap-2.5 text-xs select-none"
      >
        <span className="text-cyan-300 font-medium shrink-0">检测到新版本</span>
        <span className="text-ag-subtle">·</span>
        <span className="font-mono text-ag-text truncate max-w-[200px]" title={primaryImage}>
          {formatDockerImageName(primaryImage)}
        </span>
        {dateRange && (
          <span className="text-[11px] font-mono text-ag-subtle shrink-0">{dateRange}</span>
        )}
        {extraCount > 0 && (
          <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-mono shrink-0">
            +{extraCount}
          </span>
        )}
        <div className="flex items-center gap-1.5 shrink-0 ml-1">
          <button
            type="button"
            onClick={() => onRunComposeUpdate?.('direct')}
            className="px-2 py-0.5 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] font-medium transition"
          >
            直接更新
          </button>
          <button
            type="button"
            onClick={() => onRunComposeUpdate?.('proxy')}
            className="px-2 py-0.5 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-[11px] font-medium transition"
          >
            代理更新
          </button>
          <button
            type="button"
            onClick={() => onDismissComposePrompt?.()}
            aria-label="关闭更新提示"
            className="p-0.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text transition"
          >
            ✕
          </button>
        </div>
      </div>
    )
  }

  // 4) Reconnect setip Script/List Sync Prompt when local-mode server needs script upgrade or list refresh
  if (setipPrompt && (setipPrompt.needsListRefresh || setipPrompt.needsScriptUpgrade)) {
    return (
      <div
        data-testid="setip-sync-bar"
        className="pointer-events-auto absolute top-2 right-3 z-30 max-w-[calc(100%-1.5rem)] rounded-xl bg-ag-panel/95 backdrop-blur-md border border-amber-500/35 shadow-ag px-3 py-1.5 flex items-center gap-2.5 text-xs select-none"
      >
        <Shield className="w-3.5 h-3.5 text-amber-300 shrink-0" />
        <span className="text-amber-200 font-medium shrink-0">{formatSetipSyncPromptLabel(setipPrompt)}</span>
        <div className="flex items-center gap-1.5 shrink-0 ml-1">
          <button
            type="button"
            disabled={setipSyncing}
            onClick={() => onSyncSetipLists?.()}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-100 text-[11px] font-medium transition disabled:opacity-45"
          >
            {setipSyncing && <RefreshCw className="w-3 h-3 animate-spin" />}
            更新并推送
          </button>
          <button
            type="button"
            disabled={setipSyncing}
            onClick={() => onDismissSetipPrompt?.()}
            aria-label="关闭同步提示"
            className="p-0.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text transition disabled:opacity-40"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    )
  }

  return null
}
