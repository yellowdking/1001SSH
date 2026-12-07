import { useCallback, useEffect, useRef, useState, type MutableRefObject } from 'react'
import type { CompletionItem } from '../../types'
import { api } from '../../wailsApi'
import {
  buildBroadcastCompletionPlan,
  getRegisteredSessionTracker,
  type BroadcastCompletionStep,
} from './autocomplete'

export { buildBroadcastCompletionPlan, type BroadcastCompletionStep }

interface Options {
  enabled: boolean
  includeHistory?: boolean
  serverId: string
  sessionId: string
  inputLineRef: MutableRefObject<string>
  onFocusTerminal: () => void
  getBroadcastSessionIds?: () => string[]
}

export function useAutocomplete({
  enabled,
  includeHistory = true,
  serverId,
  sessionId,
  inputLineRef,
  onFocusTerminal,
  getBroadcastSessionIds,
}: Options) {
  const dismissedLineRef = useRef<string | null>(null)
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const reqSeqRef = useRef(0)
  const applyingRef = useRef(false)
  const focusRef = useRef(onFocusTerminal)
  focusRef.current = onFocusTerminal
  const broadcastRef = useRef(getBroadcastSessionIds)
  broadcastRef.current = getBroadcastSessionIds
  const [suggestions, setSuggestions] = useState<CompletionItem[]>([])
  const [queryLine, setQueryLine] = useState('')
  const [selectedIdx, setSelectedIdx] = useState(0)

  const suggestionsRef = useRef(suggestions)
  suggestionsRef.current = suggestions
  const selectedIdxRef = useRef(selectedIdx)
  selectedIdxRef.current = selectedIdx

  const cancelDebounce = useCallback(() => {
    if (debounceRef.current) {
      clearTimeout(debounceRef.current)
      debounceRef.current = null
    }
  }, [])

  const clearSuggestions = useCallback(
    (dismissCurrent = false) => {
      cancelDebounce()
      reqSeqRef.current++
      if (dismissCurrent && inputLineRef.current.trimStart()) {
        dismissedLineRef.current = inputLineRef.current
      } else if (!inputLineRef.current.trimStart()) {
        dismissedLineRef.current = null
      }
      suggestionsRef.current = []
      setSuggestions([])
      setQueryLine('')
    },
    [cancelDebounce, inputLineRef]
  )

  const requestSuggestions = useCallback(
    (line: string, immediate = false) => {
      cancelDebounce()
      if (!enabled || !line.trimStart()) {
        reqSeqRef.current++
        dismissedLineRef.current = null
        suggestionsRef.current = []
        setSuggestions([])
        setQueryLine('')
        return
      }
      if (!immediate && dismissedLineRef.current === line) return
      dismissedLineRef.current = null

      const run = async () => {
        const seq = ++reqSeqRef.current
        try {
          const list = await api.suggestCommandsForSession(line, serverId, sessionId)
          if (seq === reqSeqRef.current && inputLineRef.current === line) {
            const next = (list || []).slice(0, 5)
            suggestionsRef.current = next
            setSuggestions(next)
            setQueryLine(next.length > 0 ? line : '')
            setSelectedIdx(0)
          }
        } catch {
          if (seq === reqSeqRef.current) {
            suggestionsRef.current = []
            setSuggestions([])
            setQueryLine('')
          }
        }
      }

      const delay =
        immediate || [...line].length <= 1 || line.endsWith(' ') || line.endsWith('/') ? 0 : 35
      if (delay === 0) void run()
      else
        debounceRef.current = setTimeout(() => {
          debounceRef.current = null
          void run()
        }, delay)
    },
    [cancelDebounce, enabled, serverId, sessionId, inputLineRef]
  )

  const requestSuggestionsRef = useRef(requestSuggestions)
  requestSuggestionsRef.current = requestSuggestions

  useEffect(() => {
    if (!enabled) {
      clearSuggestions(false)
    } else if (inputLineRef.current.trimStart()) {
      requestSuggestionsRef.current(inputLineRef.current, true)
    }
  }, [enabled, includeHistory, clearSuggestions, inputLineRef])

  useEffect(() => {
    if (!enabled || !sessionId) return
    return api.onEvent<{ sessionId?: string; path?: string }>('autocomplete:dir-ready', (ev) => {
      if (ev?.sessionId !== sessionId) return
      const currentQuery = inputLineRef.current
      if (currentQuery && currentQuery.trimStart()) {
        requestSuggestionsRef.current(currentQuery, true)
      }
    })
  }, [enabled, sessionId, inputLineRef])

  useEffect(
    () => () => {
      reqSeqRef.current++
      cancelDebounce()
      suggestionsRef.current = []
    },
    [cancelDebounce]
  )

  const moveSelection = useCallback((delta: number) => {
    setSelectedIdx((p) => {
      const len = suggestionsRef.current.length
      return len > 0 ? (p + delta + len) % len : 0
    })
  }, [])

  const applySuggestion = useCallback(
    async (item: CompletionItem) => {
      if (applyingRef.current) return
      applyingRef.current = true
      const target = item.insertText || item.command
      const prevLine = inputLineRef.current
      const targets = broadcastRef.current?.()
      const isBroadcast = Boolean(targets && targets.length >= 2 && targets.includes(sessionId))
      const plan = isBroadcast
        ? buildBroadcastCompletionPlan(sessionId, prevLine, targets!, target)
        : buildBroadcastCompletionPlan(sessionId, prevLine, [sessionId], target)

      inputLineRef.current = target
      for (const step of plan) {
        getRegisteredSessionTracker(step.sessionId)?.setCommittedLine(target)
      }
      dismissedLineRef.current = null
      clearSuggestions(false)

      try {
        if (isBroadcast) {
          const allSamePayload =
            plan.length > 0 && plan.every((s) => s.payload === plan[0].payload)
          if (allSamePayload) {
            if (plan[0].payload) {
              await api.broadcastTerminalInput(
                plan.map((s) => s.sessionId),
                plan[0].payload
              )
            }
          } else {
            await Promise.all(
              plan
                .filter((s) => s.payload.length > 0)
                .map((s) => api.writeTerminal(s.sessionId, s.payload))
            )
          }
        } else if (plan[0]?.payload) {
          await api.writeTerminal(sessionId, plan[0].payload)
        }
        focusRef.current()
        if (inputLineRef.current === target && (target.endsWith('/') || target.endsWith(' '))) {
          requestSuggestions(target, true)
        }
      } catch {
        if (inputLineRef.current === target) {
          inputLineRef.current = prevLine
          for (const step of plan) {
            getRegisteredSessionTracker(step.sessionId)?.setCommittedLine(step.prevLine)
          }
        }
        clearSuggestions(false)
      } finally {
        applyingRef.current = false
      }
    },
    [sessionId, inputLineRef, requestSuggestions, clearSuggestions]
  )

  const applySelected = useCallback(() => {
    const chosen = suggestionsRef.current[selectedIdxRef.current] || suggestionsRef.current[0]
    if (chosen) void applySuggestion(chosen)
  }, [applySuggestion])

  return {
    suggestions,
    queryLine,
    selectedIdx,
    setSelectedIdx,
    suggestionsRef,
    requestSuggestions,
    clearSuggestions,
    moveSelection,
    applySuggestion,
    applySelected,
  }
}
