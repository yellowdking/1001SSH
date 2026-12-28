import { useCallback, useEffect, useRef, type MutableRefObject } from 'react'
import type { Terminal } from '@xterm/xterm'
import type { FitAddon } from '@xterm/addon-fit'
import type { SearchAddon } from '@xterm/addon-search'
import type { AppSettings, CompletionItem } from '../../types'
import { api } from '../../wailsApi'
import {
  applyInputToTracker,
  computeIsTuiSuppressed,
  createInputLineState,
  getActiveQueryFromState,
  inspectActiveTerminalPrompt,
  isMultiplexerLaunchCommand,
  registerSessionTracker,
  sanitizePasteText,
  type InputLineState,
} from './autocomplete'
import { copyToClipboard } from '../../shared/utils/errors'
import { inspectPasteSafety } from './pasteGuard'
import { createLogHighlighter } from './keywordHighlight'
import { base64ToUint8Array, getTerminalTheme, resolveTerminalFontFamily } from './terminalTheme'
import {
  attachDecckmHandler,
  attachOsc7Handler,
  attachRightClickPasteGuard,
  attachTerminalImeGuard as bindIme,
  attachTerminalInputHandlers as bindInput,
  createConfiguredTerminal as initTerm,
  syncTerminalImeAttrs as syncIme,
} from './terminalHandlers'
import { attachTerminalListener, notifyOsc7Cwd } from './terminalStream'
import { isAutomaticTerminalReply } from '../batch/useBatchSlice'

function isTerminalFocusBlocked(termTextarea?: HTMLTextAreaElement | null): boolean {
  if (document.querySelector('[role="dialog"]')) return true
  const activeEl = document.activeElement
  if (
    activeEl &&
    activeEl !== document.body &&
    activeEl !== termTextarea &&
    (activeEl.tagName === 'INPUT' ||
      activeEl.tagName === 'TEXTAREA' ||
      activeEl.tagName === 'SELECT' ||
      (activeEl as HTMLElement).isContentEditable)
  ) {
    return true
  }
  return false
}

interface UseTerminalOptions {
  sessionId: string
  status: string
  active: boolean
  tmuxAutoAttach?: boolean
  showSftp: boolean
  rightDrawer: string
  settings: AppSettings
  suggestionsRef: MutableRefObject<CompletionItem[]>
  inputLineRef: MutableRefObject<string>
  onRequestSuggestions: (l: string, immediate?: boolean) => void
  onClearSuggestions: () => void
  onResetAutocomplete: () => void
  onMoveSelection: (d: number) => void
  onApplySelected: () => void
  onOpenSearch: () => void
  onPasteGuard: (t: string, bracketedPasteActive: boolean) => void
  onToast?: (msg: string, type?: 'info' | 'warning' | 'error') => void
  getBroadcastSessionIds?: () => string[]
}

export function useTerminalInstance(opts: UseTerminalOptions) {
  const { sessionId, status, active, tmuxAutoAttach = false, showSftp, rightDrawer, settings } = opts
  const containerRef = useRef<HTMLDivElement | null>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const searchAddonRef = useRef<SearchAddon | null>(null)
  const imeRef = useRef<((f?: boolean) => void) | null>(null)
  const lastSizeRef = useRef<{ cols: number; rows: number } | null>(null)
  const trackerRef = useRef<InputLineState>(createInputLineState(''))
  const isMultiplexerAltRef = useRef<boolean>(Boolean(tmuxAutoAttach))
  const appCursorKeysRef = useRef<boolean>(false)
  const lastSubmittedCmdRef = useRef<string>('')
  const lastWriteErrAtRef = useRef<number>(0)
  const sRef = useRef(settings)
  sRef.current = settings
  const cRef = useRef(opts)
  cRef.current = opts

  useEffect(() => {
    if (tmuxAutoAttach) {
      isMultiplexerAltRef.current = true
    }
  }, [tmuxAutoAttach])

  const syncTrackerState = useCallback((next: InputLineState) => {
    trackerRef.current = next
    cRef.current.inputLineRef.current = getActiveQueryFromState(next)
  }, [])

  const resetTracker = useCallback(() => {
    syncTrackerState(createInputLineState(''))
  }, [syncTrackerState])

  useEffect(() => {
    return registerSessionTracker(sessionId, {
      getState: () => trackerRef.current,
      setState: (next) => {
        syncTrackerState(next)
      },
      getCommittedLine: () => (trackerRef.current.dirty ? '' : trackerRef.current.text),
      setCommittedLine: (nextText: string) => {
        syncTrackerState(createInputLineState(nextText))
      },
    })
  }, [sessionId, syncTrackerState])

  const isTuiSuppressed = useCallback((): boolean => {
    const t = termRef.current
    if (!t) return false
    const appCursor = appCursorKeysRef.current || Boolean(t.modes?.applicationCursorKeysMode)
    return computeIsTuiSuppressed(t.buffer?.active?.type, isMultiplexerAltRef.current, appCursor)
  }, [])

  const notifyWriteError = useCallback((msg: string, type: 'warning' | 'error' = 'error') => {
    const now = Date.now()
    if (now - lastWriteErrAtRef.current < 2500) return
    lastWriteErrAtRef.current = now
    cRef.current.onToast?.(msg, type)
  }, [])

  const enqueueWrite = useCallback((d: string, isUserInput = true) => {
    if (!d) return
    if (isUserInput && cRef.current.active) {
      const targets = cRef.current.getBroadcastSessionIds?.()
      if (targets && targets.length >= 2 && targets.includes(sessionId)) {
        void api.broadcastTerminalInput(targets, d).then((written) => {
          if (typeof written === 'number' && written < targets.length) {
            notifyWriteError(`部分终端写入失败 (${targets.length - written}/${targets.length})`, 'warning')
          }
        }).catch(() => {
          notifyWriteError('广播写入失败')
        })
        return
      }
    }
    void api.writeTerminal(sessionId, d).catch(() => {
      if (isUserInput) {
        notifyWriteError('终端写入失败')
      }
    })
  }, [sessionId, notifyWriteError])

  const sendResize = useCallback((cols: number, rows: number) => {
    if (cols <= 0 || rows <= 0) return
    const prev = lastSizeRef.current
    if (prev && prev.cols === cols && prev.rows === rows) return
    lastSizeRef.current = { cols, rows }
    void api.resizeTerminal(sessionId, cols, rows).catch(() => {})
  }, [sessionId])

  const focusAfterPaste = useCallback((t: Terminal) => {
    if (cRef.current.active && !isTerminalFocusBlocked(t.textarea)) {
      t.focus()
    } else {
      requestAnimationFrame(() => {
        const curTerm = termRef.current
        if (curTerm && cRef.current.active && !isTerminalFocusBlocked(curTerm.textarea)) {
          curTerm.focus()
        }
      })
    }
  }, [])

  const doPaste = useCallback((raw: string, guarded: boolean) => {
    const t = termRef.current
    const s = sanitizePasteText(raw)
    if (!t || !s) return
    if (guarded && sRef.current.pasteGuardEnabled) {
      const bracketed = t.modes.bracketedPasteMode
      const c = inspectPasteSafety(s, bracketed)
      if (c.needsConfirm) {
        cRef.current.onPasteGuard(s, bracketed)
        return
      }
    }
    t.paste(s)
    focusAfterPaste(t)
  }, [focusAfterPaste])
  const commitPaste = useCallback((r: string) => doPaste(r, false), [doPaste])
  const pasteText = useCallback((r: string) => doPaste(r, true), [doPaste])
  const fillInput = useCallback((raw: string) => {
    const t = termRef.current
    const s = sanitizePasteText(raw).replace(/\n+$/, '')
    if (!t || !s) return
    const bracketed = Boolean(t.modes.bracketedPasteMode)
    // Non-executing fill MUST NEVER silently send \r for lines 1..N-1 when remote bracketed paste is off,
    // even if global pasteGuardEnabled was disabled by the user.
    if (!bracketed && s.includes('\n')) {
      cRef.current.onPasteGuard(s, false)
      return
    }
    if (sRef.current.pasteGuardEnabled) {
      const c = inspectPasteSafety(s, bracketed)
      if (c.needsConfirm) {
        cRef.current.onPasteGuard(s, bracketed)
        return
      }
    }
    if (!s.includes('\n') && !isTuiSuppressed()) {
      const prevState = trackerRef.current
      let nextState: InputLineState
      if (prevState.dirty) {
        const promptInfo = inspectActiveTerminalPrompt(t)
        if (!promptInfo.secret && promptInfo.extractedCommand !== null) {
          nextState = createInputLineState(promptInfo.extractedCommand + s)
        } else if (!promptInfo.secret) {
          nextState = createInputLineState(s)
        } else {
          nextState = { text: '', cursor: 0, dirty: true }
        }
      } else {
        const cps = [...prevState.text]
        const cur = Math.max(0, Math.min(prevState.cursor, cps.length))
        const ins = [...s]
        cps.splice(cur, 0, ...ins)
        nextState = { text: cps.join(''), cursor: cur + ins.length, dirty: false }
      }
      t.paste(s)
      // t.paste triggers term.onData synchronously; explicitly ensure tracker matches single-line fill
      syncTrackerState(nextState)
      const q = getActiveQueryFromState(nextState)
      if (sRef.current.autocompleteEnabled && q.trimStart()) {
        cRef.current.onRequestSuggestions(q)
      }
    } else {
      t.paste(s)
    }
    focusAfterPaste(t)
  }, [focusAfterPaste, isTuiSuppressed, syncTrackerState])

  const syncSize = useCallback(() => {
    const f = fitRef.current
    const t = termRef.current
    const el = containerRef.current
    if (!f || !t || !el || el.clientWidth === 0 || el.clientHeight === 0) return
    try {
      const proposed = f.proposeDimensions()
      if (proposed && proposed.cols === t.cols && proposed.rows === t.rows) {
        sendResize(t.cols, t.rows)
        return
      }
      f.fit()
      sendResize(t.cols, t.rows)
    } catch {
      /**/
    }
  }, [sendResize])

  useEffect(() => {
    const t = termRef.current
    if (t) {
      const nextTheme = getTerminalTheme(settings.theme)
      t.options.theme = nextTheme
      const viewport = containerRef.current?.querySelector<HTMLElement>('.xterm-viewport')
      if (viewport && nextTheme.background) {
        viewport.style.setProperty('background-color', nextTheme.background, 'important')
      }
      if (typeof t.refresh === 'function' && t.rows > 0) {
        t.refresh(0, t.rows - 1)
      }
    }
  }, [settings.theme])

  useEffect(() => {
    const t = termRef.current
    if (t) {
      t.options.fontSize = settings.terminalFontSize
      t.options.fontFamily = resolveTerminalFontFamily(settings.terminalFontFamily)
      t.options.scrollback = settings.scrollbackLines || 8000
      if (cRef.current.active) syncSize()
    }
  }, [settings.terminalFontSize, settings.terminalFontFamily, settings.scrollbackLines, syncSize])

  useEffect(() => {
    syncIme(termRef.current, settings.autoSwitchEnglishIme)
    if (active && settings.autoSwitchEnglishIme && !isTerminalFocusBlocked(termRef.current?.textarea)) {
      imeRef.current?.(true)
    }
  }, [settings.autoSwitchEnglishIme, active])

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    lastSizeRef.current = null
    isMultiplexerAltRef.current = Boolean(cRef.current.tmuxAutoAttach)
    appCursorKeysRef.current = false
    lastSubmittedCmdRef.current = ''
    resetTracker()

    const { term, fit, searchAddon } = initTerm(el, sRef.current)
    termRef.current = term
    fitRef.current = fit
    searchAddonRef.current = searchAddon
    sendResize(term.cols, term.rows)

    let dec = new TextDecoder('utf-8')
    let decActive = false
    const hl = createLogHighlighter()
    let wasHighlighting = false
    let inAltScreen = term.buffer.active.type === 'alternate'
    let pendingWrites = 0
    let escTail = ''
    let awaitingPtyPromptResync = false
    const ALT_SCREEN_RE = /\x1b\[\?(?:[0-9]+;)*(?:47|1047|1049)(?:;[0-9]+)*([hl])/g
    const INCOMPLETE_ALT_TAIL_RE = /\x1b(?:\[(?:\?[0-9;]{0,64})?)?$/

    const tryResyncDirtyFromBuffer = (typedSuffix = ''): boolean => {
      if (!trackerRef.current.dirty || isTuiSuppressed()) return false
      const info = inspectActiveTerminalPrompt(term)
      if (info.secret) {
        cRef.current.onClearSuggestions()
        return false
      }
      if (info.extractedCommand === null) return false
      const combined = info.extractedCommand + typedSuffix
      syncTrackerState(createInputLineState(combined))
      const q = getActiveQueryFromState(trackerRef.current)
      if (sRef.current.autocompleteEnabled && q.trimStart()) {
        cRef.current.onRequestSuggestions(q)
      } else {
        cRef.current.onClearSuggestions()
      }
      return true
    }

    const queuedWrite = (payload: string | Uint8Array) => {
      if (typeof payload === 'string' ? payload.length === 0 : payload.byteLength === 0) return
      pendingWrites++
      term.write(payload, () => {
        pendingWrites = Math.max(0, pendingWrites - 1)
        if (pendingWrites === 0) {
          inAltScreen = term.buffer.active.type === 'alternate'
          if (isTuiSuppressed()) {
            awaitingPtyPromptResync = false
            resetTracker()
            cRef.current.onResetAutocomplete()
          } else {
            const info = inspectActiveTerminalPrompt(term)
            if (info.secret) {
              awaitingPtyPromptResync = false
              cRef.current.onClearSuggestions()
            } else if (awaitingPtyPromptResync && trackerRef.current.dirty) {
              awaitingPtyPromptResync = false
              tryResyncDirtyFromBuffer('')
            }
          }
        }
      })
    }

    const flushHighlighter = () => {
      if (!wasHighlighting) return
      wasHighlighting = false
      const hlTail = hl.reset()
      if (hlTail) queuedWrite(hlTail)
    }

    const flushPipelineForRawMode = () => {
      // Chronological order: hl.pending (oldest) -> escTail -> trailing UTF-8 decoder bytes
      if (wasHighlighting) {
        wasHighlighting = false
        const hlTail = hl.reset()
        if (hlTail) queuedWrite(hlTail)
      }
      if (escTail) {
        const tail = escTail
        escTail = ''
        queuedWrite(tail)
      }
      if (decActive) {
        const decodedTail = dec.decode()
        decActive = false
        dec = new TextDecoder('utf-8')
        if (decodedTail) queuedWrite(decodedTail)
      }
    }

    const decckmSub = attachDecckmHandler(term, (enabled) => {
      const wasEnabled = appCursorKeysRef.current
      appCursorKeysRef.current = enabled
      if (enabled && !wasEnabled) {
        awaitingPtyPromptResync = false
        resetTracker()
        cRef.current.onResetAutocomplete()
      }
    })

    const onBufferChange = term.buffer.onBufferChange((buf) => {
      const isAlt = buf.type === 'alternate'
      if (pendingWrites === 0) {
        inAltScreen = isAlt
      }
      if (isAlt) {
        if (!isMultiplexerAltRef.current && isMultiplexerLaunchCommand(lastSubmittedCmdRef.current)) {
          isMultiplexerAltRef.current = true
        }
        lastSubmittedCmdRef.current = ''
        awaitingPtyPromptResync = false
        resetTracker()
        cRef.current.onResetAutocomplete()
      } else {
        isMultiplexerAltRef.current = false
        appCursorKeysRef.current = Boolean(term.modes?.applicationCursorKeysMode)
      }
    })

    const onCopy = (e: ClipboardEvent) => {
      const hasSel = typeof term.hasSelection === 'function' ? term.hasSelection() : Boolean(term.getSelection())
      if (!hasSel) return
      const sel = term.getSelection()
      if (!sel) return
      if (e.clipboardData) {
        e.clipboardData.setData('text/plain', sel)
        e.preventDefault()
        e.stopImmediatePropagation()
      } else {
        e.preventDefault()
        void copyToClipboard(sel)
      }
    }
    const onPaste = (e: ClipboardEvent) => {
      const t = e.clipboardData?.getData('text/plain')
      if (t) {
        e.preventDefault()
        e.stopImmediatePropagation()
        pasteText(t)
      }
    }
    el.addEventListener('copy', onCopy, true)
    el.addEventListener('paste', onPaste, true)
    const rightClickGuard = attachRightClickPasteGuard(el, term)
    const inputHandlers = bindInput({
      term,
      enqueueWrite,
      pasteText,
      suggestionsRef: cRef.current.suggestionsRef,
      isTuiSuppressed,
      onOpenSearch: () => cRef.current.onOpenSearch(),
      onMoveSelection: (d) => cRef.current.onMoveSelection(d),
      onApplySelected: () => cRef.current.onApplySelected(),
      onClearSuggestions: () => cRef.current.onClearSuggestions(),
    })
    const ime = bindIme(el, term, () => cRef.current.active, () => sRef.current.autoSwitchEnglishIme)
    imeRef.current = ime.trigger
    const coreService = (
      term as unknown as { _core?: { coreService?: { onUserInput?: (cb: () => void) => { dispose: () => void } } } }
    )._core?.coreService
    let pendingUserInput = false
    const onUserInput =
      typeof coreService?.onUserInput === 'function'
        ? coreService.onUserInput(() => {
            pendingUserInput = true
          })
        : null
    const onData = term.onData((d) => {
      const isUserInput = onUserInput ? pendingUserInput && !isAutomaticTerminalReply(d) : !isAutomaticTerminalReply(d)
      pendingUserInput = false
      enqueueWrite(d, isUserInput)
      if (!isUserInput) return
      const c = cRef.current
      if (isTuiSuppressed()) {
        awaitingPtyPromptResync = false
        resetTracker()
        c.onResetAutocomplete()
        return
      }

      const promptCheck = inspectActiveTerminalPrompt(term)
      if (promptCheck.secret) {
        if (d.includes('\r') || d.includes('\n') || d.includes('\x03') || d.includes('\x04')) {
          resetTracker()
        } else {
          syncTrackerState({ text: '', cursor: 0, dirty: true })
        }
        awaitingPtyPromptResync = false
        c.onClearSuggestions()
        return
      }

      const wasDirty = trackerRef.current.dirty
      const res = applyInputToTracker(trackerRef.current, d)
      if (res.submittedCommand) {
        lastSubmittedCmdRef.current = res.submittedCommand
      }
      if (res.ctrlLPressed) {
        return
      }

      if (res.needsPromptResync && res.state.dirty) {
        // User typed printable character(s) while tracker was dirty: try live xterm prompt extraction immediately
        const cleanPrintable = d.startsWith('\x1b[200~') || d.startsWith('\x9b200~')
          ? sanitizePasteText(d)
          : d
        if (tryResyncDirtyFromBuffer(cleanPrintable)) {
          awaitingPtyPromptResync = false
          return
        }
      }

      syncTrackerState(res.state)
      if (!wasDirty && res.state.dirty) {
        // Transitioned into dirty (e.g. Up/Down history or raw shell Tab) -> close popup and resync when PTY echo arrives
        awaitingPtyPromptResync = true
        c.onClearSuggestions()
        return
      }

      const activeQuery = getActiveQueryFromState(res.state)
      if (sRef.current.autocompleteEnabled && activeQuery.trimStart()) {
        c.onRequestSuggestions(activeQuery)
      } else {
        c.onClearSuggestions()
      }
    })
    let lastOsc7Path = ''
    const osc7Sub = attachOsc7Handler(term, (cwdPath) => {
      if (cwdPath === lastOsc7Path) return
      lastOsc7Path = cwdPath
      void api.setSessionCwd(sessionId, cwdPath).catch(() => {})
      notifyOsc7Cwd(sessionId, cwdPath)
    })
    const onResize = term.onResize(({ cols, rows }) => {
      sendResize(cols, rows)
    })
    const unsub = attachTerminalListener(sessionId, (data) => {
      if (!data) return
      const b = base64ToUint8Array(data)
      if (!sRef.current.keywordHighlightEnabled) {
        flushPipelineForRawMode()
        queuedWrite(b)
        return
      }
      if (inAltScreen && !escTail && b.indexOf(0x1b) === -1) {
        decActive = true
        const text = dec.decode(b, { stream: true })
        if (text) queuedWrite(text)
        return
      }

      decActive = true
      let chunk = escTail + dec.decode(b, { stream: true })
      escTail = ''
      const tailMatch = INCOMPLETE_ALT_TAIL_RE.exec(chunk)
      if (tailMatch) {
        escTail = tailMatch[0]
        chunk = chunk.slice(0, tailMatch.index)
      }
      if (!chunk) return

      ALT_SCREEN_RE.lastIndex = 0
      let cursor = 0
      let match: RegExpExecArray | null
      while ((match = ALT_SCREEN_RE.exec(chunk)) !== null) {
        const seg = chunk.slice(cursor, match.index)
        if (seg) {
          if (inAltScreen) {
            queuedWrite(seg)
          } else {
            wasHighlighting = true
            const out = hl.highlight(seg)
            if (out) queuedWrite(out)
          }
        }
        if (match[1] === 'h') {
          if (!inAltScreen) flushHighlighter()
          inAltScreen = true
          if (!isMultiplexerAltRef.current && isMultiplexerLaunchCommand(lastSubmittedCmdRef.current)) {
            isMultiplexerAltRef.current = true
          }
          lastSubmittedCmdRef.current = ''
          resetTracker()
          cRef.current.onResetAutocomplete()
        } else {
          inAltScreen = false
          isMultiplexerAltRef.current = false
        }
        queuedWrite(match[0])
        cursor = match.index + match[0].length
      }

      const rest = chunk.slice(cursor)
      if (rest) {
        if (inAltScreen) {
          queuedWrite(rest)
        } else {
          wasHighlighting = true
          const out = hl.highlight(rest)
          if (out) queuedWrite(out)
        }
      }
    })
    let roT = 0
    const ro = new ResizeObserver(() => {
      if (!cRef.current.active) return
      clearTimeout(roT)
      roT = window.setTimeout(() => {
        if (!cRef.current.active || el.clientWidth === 0 || el.clientHeight === 0) return
        try {
          const proposed = fit.proposeDimensions()
          if (proposed && proposed.cols === term.cols && proposed.rows === term.rows) return
          fit.fit()
        } catch {
          /**/
        }
      }, 80)
    })
    ro.observe(el)
    return () => {
      clearTimeout(roT)
      el.removeEventListener('copy', onCopy, true)
      el.removeEventListener('paste', onPaste, true)
      rightClickGuard.detach()
      inputHandlers.detach()
      ime.detach()
      imeRef.current = null
      ro.disconnect()
      unsub()
      decckmSub.dispose()
      onBufferChange.dispose()
      onUserInput?.dispose()
      onData.dispose()
      osc7Sub.dispose()
      onResize.dispose()
      term.dispose()
      termRef.current = null
      fitRef.current = null
      searchAddonRef.current = null
      lastSizeRef.current = null
    }
  }, [sessionId, enqueueWrite, pasteText, sendResize, isTuiSuppressed, resetTracker, syncTrackerState])

  useEffect(() => {
    if (status !== 'connected') return
    if (active) syncSize()
    const t = setTimeout(() => {
      if (cRef.current.active) syncSize()
      if (active && !isTerminalFocusBlocked(termRef.current?.textarea)) {
        termRef.current?.focus()
        imeRef.current?.(true)
      }
    }, 120)
    return () => clearTimeout(t)
  }, [status, active, syncSize])

  useEffect(() => {
    if (!active) return
    const rafId = requestAnimationFrame(() => {
      if (cRef.current.active) syncSize()
    })
    const id = setTimeout(() => {
      if (!cRef.current.active) return
      syncSize()
      if (!isTerminalFocusBlocked(termRef.current?.textarea)) {
        termRef.current?.focus()
        imeRef.current?.(true)
      }
    }, 40)
    return () => {
      cancelAnimationFrame(rafId)
      clearTimeout(id)
    }
  }, [active, showSftp, rightDrawer, settings.monitorBarEnabled, syncSize])

  return { containerRef, termRef, searchAddonRef, pasteText, fillInput, commitPaste, resetTracker }
}
