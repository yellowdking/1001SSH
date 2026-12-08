import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import { SearchAddon } from '@xterm/addon-search'
import { Unicode11Addon } from '@xterm/addon-unicode11'
import type { AppSettings, CompletionItem } from '../../types'
import { api } from '../../wailsApi'
import { copyToClipboard, isAllowedExternalUrl, isMacPlatform, readFromClipboard } from '../../shared/utils/errors'
import { getTerminalTheme, resolveTerminalFontFamily } from './terminalTheme'

function openTerminalExternalUrl(uri: string) {
  if (!isAllowedExternalUrl(uri)) return
  void api.openExternalURL(uri).catch(() => {})
}

export function createConfiguredTerminal(el: HTMLDivElement, settings: AppSettings) {
  const term = new Terminal({
    cursorBlink: true,
    cursorStyle: 'bar',
    cursorWidth: 2,
    fontFamily: resolveTerminalFontFamily(settings.terminalFontFamily),
    fontSize: settings.terminalFontSize,
    fontWeight: '400',
    fontWeightBold: '600',
    customGlyphs: true,
    lineHeight: 1.15,
    letterSpacing: 0,
    convertEol: false,
    windowsMode: false,
    scrollSensitivity: 0.34,
    scrollback: settings.scrollbackLines || 8000,
    allowTransparency: true,
    allowProposedApi: true,
    linkHandler: {
      activate: (_ev, uri) => {
        openTerminalExternalUrl(uri)
      },
    },
    theme: getTerminalTheme(settings.theme),
  })
  const fit = new FitAddon()
  const searchAddon = new SearchAddon()
  term.loadAddon(fit)
  term.loadAddon(new WebLinksAddon((_ev, uri) => { openTerminalExternalUrl(uri) }))
  term.loadAddon(searchAddon)
  term.loadAddon(new Unicode11Addon())
  term.unicode.activeVersion = '11'
  term.open(el)
  fit.fit()
  return { term, fit, searchAddon }
}

export function parseOsc7PosixPath(raw: string): string | null {
  const trimmed = (raw || '').trim()
  if (!trimmed) return null
  let rawPath = trimmed
  if (/^file:\/\//i.test(trimmed)) {
    const afterScheme = trimmed.slice(7)
    const slashIdx = afterScheme.indexOf('/')
    if (slashIdx < 0) return null
    rawPath = afterScheme.slice(slashIdx)
  } else if (!trimmed.startsWith('/')) {
    return null
  }
  let decoded = rawPath
  try {
    decoded = decodeURIComponent(rawPath)
  } catch {
    decoded = rawPath
  }
  if (!decoded.startsWith('/') || decoded.includes('\0')) return null
  const parts = decoded.split('/')
  const stack: string[] = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') {
      stack.pop()
    } else {
      stack.push(part)
    }
  }
  return '/' + stack.join('/')
}

export function attachOsc7Handler(
  term: Pick<Terminal, 'parser'>,
  onPath: (posixPath: string) => void
): { dispose: () => void } {
  const register = term.parser?.registerOscHandler
  if (typeof register !== 'function') {
    return { dispose: () => {} }
  }
  const sub = term.parser.registerOscHandler(7, (data: string) => {
    const parsed = parseOsc7PosixPath(data)
    if (parsed) onPath(parsed)
    return false
  })
  return {
    dispose: () => {
      sub?.dispose?.()
    },
  }
}

export function attachDecckmHandler(
  term: Pick<Terminal, 'parser'>,
  onToggle: (enabled: boolean) => void
): { dispose: () => void } {
  const register = term.parser?.registerCsiHandler
  if (typeof register !== 'function') {
    return { dispose: () => {} }
  }
  const hasParam1 = (params: unknown): boolean => {
    if (!params) return false
    const arr = Array.isArray(params)
      ? params
      : typeof (params as { toArray?: () => unknown[] }).toArray === 'function'
        ? (params as { toArray: () => unknown[] }).toArray()
        : typeof (params as { params?: unknown[]; length?: number }).length === 'number' &&
            Array.isArray((params as { params?: unknown[] }).params)
          ? (params as { params: unknown[] }).params.slice(0, (params as { length: number }).length)
          : []
    return arr.some((p) => (Array.isArray(p) ? p[0] === 1 : p === 1))
  }
  const subH = term.parser.registerCsiHandler({ prefix: '?', final: 'h' }, (params) => {
    if (hasParam1(params)) onToggle(true)
    return false
  })
  const subL = term.parser.registerCsiHandler({ prefix: '?', final: 'l' }, (params) => {
    if (hasParam1(params)) onToggle(false)
    return false
  })
  return {
    dispose: () => {
      subH?.dispose?.()
      subL?.dispose?.()
    },
  }
}

export interface HandlerDeps {
  term: Terminal
  enqueueWrite: (data: string) => void
  pasteText: (raw: string) => void
  suggestionsRef: React.MutableRefObject<CompletionItem[]>
  isTuiSuppressed?: () => boolean
  onOpenSearch: () => void
  onMoveSelection: (delta: number) => void
  onApplySelected: () => void
  onClearSuggestions: () => void
  isMac?: boolean
}

const WHEEL_IDLE_MS = 250
const ALT_PACE_MS = 16
const MAX_ALT_PENDING = 8

export function attachRightClickPasteGuard(el: HTMLElement, term: Pick<Terminal, 'focus'>) {
  const suppressRightButton = (e: MouseEvent) => {
    if (e.button === 2 && !e.shiftKey && !e.altKey) {
      e.preventDefault()
      e.stopPropagation()
      term.focus?.()
    }
  }
  el.addEventListener('mousedown', suppressRightButton, true)
  el.addEventListener('mouseup', suppressRightButton, true)
  return {
    detach: () => {
      el.removeEventListener('mousedown', suppressRightButton, true)
      el.removeEventListener('mouseup', suppressRightButton, true)
    },
  }
}

export function attachTerminalInputHandlers(d: HandlerDeps) {
  const isMac = d.isMac ?? isMacPlatform()
  let pixelRemainder = 0
  let lastWheelAt = 0
  let trackpadGesture = false
  let altPendingSteps = 0
  let lastAltDir: -1 | 0 | 1 = 0
  let altPaceTimer: ReturnType<typeof setTimeout> | null = null

  const cancelAltPacer = () => {
    if (altPaceTimer !== null) {
      clearTimeout(altPaceTimer)
      altPaceTimer = null
    }
    altPendingSteps = 0
    lastAltDir = 0
  }

  const emitSingleAltArrow = (dir: -1 | 1) => {
    const prefix = d.term.modes?.applicationCursorKeysMode ? '\x1bO' : '\x1b['
    d.enqueueWrite(dir > 0 ? `${prefix}B` : `${prefix}A`)
  }

  const scheduleAltCooldownOrDrain = () => {
    if (altPaceTimer !== null) return
    altPaceTimer = setTimeout(() => {
      altPaceTimer = null
      const isAltStillValid =
        d.term.buffer.active.type !== 'normal' &&
        d.term.modes.mouseTrackingMode === 'none'
      if (!isAltStillValid || altPendingSteps <= 0 || lastAltDir === 0) {
        cancelAltPacer()
        return
      }
      const dir = lastAltDir
      altPendingSteps--
      emitSingleAltArrow(dir)
      scheduleAltCooldownOrDrain()
    }, ALT_PACE_MS)
  }

  const bufSub =
    typeof d.term.buffer?.onBufferChange === 'function'
      ? d.term.buffer.onBufferChange((buf) => {
          if (buf.type === 'normal') cancelAltPacer()
        })
      : null

  d.term.attachCustomWheelEventHandler((ev: WheelEvent) => {
    const now = Date.now()
    if (now - lastWheelAt > WHEEL_IDLE_MS) {
      pixelRemainder = 0
      trackpadGesture = false
    }
    if (ev.deltaY === 0) {
      if (ev.deltaX) {
        trackpadGesture = true
        lastWheelAt = now
      }
      return true
    }

    const isNormal = d.term.buffer.active.type === 'normal'
    const isAltNoMouse = !isNormal && d.term.modes.mouseTrackingMode === 'none'
    if (!isNormal && !isAltNoMouse) {
      pixelRemainder = 0
      cancelAltPacer()
      return true
    }
    if (isNormal && (altPaceTimer !== null || altPendingSteps > 0)) {
      cancelAltPacer()
    }

    ev.preventDefault()
    if ((pixelRemainder > 0 && ev.deltaY < 0) || (pixelRemainder < 0 && ev.deltaY > 0)) {
      pixelRemainder = 0
    }
    lastWheelAt = now

    const mode = ev.deltaMode ?? 0
    let steps = 0
    if (mode === 1) {
      // DOM_DELTA_LINE
      pixelRemainder = 0
      const rounded = Math.round(ev.deltaY)
      steps = rounded !== 0 ? rounded : ev.deltaY > 0 ? 1 : -1
    } else if (mode === 2) {
      // DOM_DELTA_PAGE
      pixelRemainder = 0
      const pageLines = Math.max(1, (d.term.rows || 24) - 1)
      const rounded = Math.round(ev.deltaY * pageLines)
      steps = rounded !== 0 ? rounded : ev.deltaY > 0 ? pageLines : -pageLines
    } else {
      // DOM_DELTA_PIXEL (Windows WebView2 notched wheel / Precision Touchpad / macOS Magic Trackpad)
      const rawWheelDeltaY = (ev as WheelEvent & { wheelDeltaY?: number }).wheelDeltaY
      const hasExactWheelNotch =
        typeof rawWheelDeltaY === 'number' &&
        rawWheelDeltaY !== 0 &&
        Math.abs(rawWheelDeltaY) >= 120 &&
        Math.abs(rawWheelDeltaY) % 120 === 0 &&
        (!isMac || Math.abs(ev.deltaY) >= 80)
      const hasFallbackWheelNotch =
        rawWheelDeltaY === undefined && Math.abs(ev.deltaY) >= 80

      if (!trackpadGesture && !ev.deltaX && (hasExactWheelNotch || hasFallbackWheelNotch)) {
        pixelRemainder = 0
        const notches = hasExactWheelNotch
          ? Math.max(1, Math.min(6, Math.round(Math.abs(rawWheelDeltaY!) / 120)))
          : Math.max(1, Math.min(6, Math.round(Math.abs(ev.deltaY) / 100)))
        steps = ev.deltaY > 0 ? notches : -notches
      } else {
        trackpadGesture = true
        const fontSize = d.term.options?.fontSize || 14
        const pxPerLine = isMac
          ? Math.max(14, Math.round(fontSize * 1.15))
          : Math.max(28, Math.round(fontSize * 2.35))
        pixelRemainder += ev.deltaY
        steps = Math.trunc(pixelRemainder / pxPerLine)
        pixelRemainder -= steps * pxPerLine
      }
    }

    if (steps === 0) return false

    if (isNormal) {
      const clamped = Math.max(-120, Math.min(120, steps))
      d.term.scrollLines(clamped)
      return false
    }

    const dir: -1 | 1 = steps > 0 ? 1 : -1
    const count = Math.abs(steps)
    if (lastAltDir !== 0 && lastAltDir !== dir) {
      cancelAltPacer()
    }

    if (altPaceTimer === null) {
      lastAltDir = dir
      emitSingleAltArrow(dir)
      altPendingSteps = Math.min(MAX_ALT_PENDING, count - 1)
      scheduleAltCooldownOrDrain()
    } else {
      lastAltDir = dir
      altPendingSteps = Math.min(MAX_ALT_PENDING, altPendingSteps + count)
    }
    return false
  })

  d.term.attachCustomKeyEventHandler((ev: KeyboardEvent) => {
    if (ev.type !== 'keydown') return true
    if (ev.isComposing || ev.keyCode === 229) return true
    const k = ev.key.toLowerCase()
    const isSearchKey = isMac
      ? ev.metaKey && !ev.ctrlKey && !ev.altKey && !ev.shiftKey && k === 'f'
      : ev.ctrlKey && !ev.metaKey && !ev.altKey && k === 'f'
    if (isSearchKey) { ev.preventDefault(); d.onOpenSearch(); return false }
    if (ev.metaKey && !ev.ctrlKey && !ev.altKey && !ev.shiftKey) {
      if (k === 'c') {
        const hasSel = typeof d.term.hasSelection === 'function' ? d.term.hasSelection() : Boolean(d.term.getSelection())
        if (hasSel) {
          ev.preventDefault()
          const s = d.term.getSelection()
          if (s) void copyToClipboard(s)
          return false
        }
      }
      if (k === 'v') {
        ev.preventDefault()
        void readFromClipboard().then((t) => { if (t) d.pasteText(t) })
        return false
      }
      if (k === 'k') {
        ev.preventDefault()
        if (typeof d.term.clear === 'function') d.term.clear()
        return false
      }
      if (k === 'a') {
        ev.preventDefault()
        if (typeof d.term.selectAll === 'function') d.term.selectAll()
        return false
      }
    }
    if (ev.ctrlKey && ev.shiftKey && k === 'c') {
      ev.preventDefault()
      const s = d.term.getSelection()
      if (s) void copyToClipboard(s)
      return false
    }
    if (ev.ctrlKey && ev.shiftKey && k === 'v') {
      ev.preventDefault()
      void readFromClipboard().then((t) => { if (t) d.pasteText(t) })
      return false
    }
    const tuiSuppressed = d.isTuiSuppressed
      ? d.isTuiSuppressed()
      : d.term.buffer.active.type !== 'normal'
    if (!tuiSuppressed && d.suggestionsRef.current.length > 0) {
      if (ev.key === 'ArrowDown') { ev.preventDefault(); d.onMoveSelection(1); return false }
      if (ev.key === 'ArrowUp') { ev.preventDefault(); d.onMoveSelection(-1); return false }
      if (ev.key === 'Tab') { ev.preventDefault(); d.onApplySelected(); return false }
      if (ev.key === 'Escape') { ev.preventDefault(); d.onClearSuggestions(); return false }
    }
    return true
  })

  return {
    detach: () => {
      cancelAltPacer()
      bufSub?.dispose()
    },
  }
}

export function syncTerminalImeAttrs(term: Terminal | null, enabled: boolean, isMac = isMacPlatform()) {
  const ta = term?.textarea
  if (!ta) return
  ta.setAttribute('autocapitalize', 'off')
  ta.setAttribute('spellcheck', 'false')
  if (enabled && !isMac) {
    ta.setAttribute('inputmode', 'url')
    ta.setAttribute('lang', 'en')
  } else {
    ta.removeAttribute('inputmode')
    ta.removeAttribute('lang')
  }
}

interface TerminalImeGuard {
  trigger: (force?: boolean) => void
  detach: () => void
}

export function attachTerminalImeGuard(
  el: HTMLElement,
  term: Terminal,
  isActive: () => boolean,
  isEnabled: () => boolean,
  isMac = isMacPlatform()
): TerminalImeGuard {
  const ta = term.textarea
  syncTerminalImeAttrs(term, isEnabled(), isMac)
  if (isMac) {
    return {
      trigger: () => {},
      detach: () => {},
    }
  }

  let lastTrigger = 0
  let retryTimer: ReturnType<typeof setTimeout> | null = null
  let isComposing = false
  let refocusing = false

  const clearRetry = () => {
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null }
  }

  const trigger = (force = false) => {
    if (!isActive() || !isEnabled() || isComposing) return
    const now = Date.now()
    if (!force && now - lastTrigger < 100) return
    lastTrigger = now
    void api.switchTerminalIme().catch(() => {})
    clearRetry()
    retryTimer = setTimeout(() => {
      retryTimer = null
      if (isActive() && isEnabled() && !isComposing) void api.switchTerminalIme().catch(() => {})
    }, 80)
  }

  const isOtherInput = () => {
    if (document.querySelector('[role="dialog"]')) return true
    const a = document.activeElement
    return Boolean(a && a !== ta && (a.tagName === 'INPUT' || a.tagName === 'TEXTAREA' || a.tagName === 'SELECT' || (a as HTMLElement).isContentEditable))
  }

  const onFocus = () => { if (!refocusing) trigger() }
  const onCompStart = () => { isComposing = true }
  const onCompEnd = () => { isComposing = false }

  const onPointerDown = () => {
    if (!isActive() || !isEnabled() || isComposing) return
    if (!ta || document.activeElement !== ta) trigger(true)
  }

  const onWindowFocus = () => {
    if (!isActive() || !isEnabled() || isComposing || isOtherInput()) return
    if (ta && document.activeElement === ta && !refocusing) {
      refocusing = true
      try { ta.blur(); ta.focus({ preventScroll: true }) } finally { refocusing = false }
    }
    trigger(true)
  }

  const onVis = () => { if (!document.hidden) onWindowFocus() }

  ta?.addEventListener('focus', onFocus)
  ta?.addEventListener('compositionstart', onCompStart)
  ta?.addEventListener('compositionend', onCompEnd)
  el.addEventListener('pointerdown', onPointerDown, true)
  window.addEventListener('focus', onWindowFocus)
  document.addEventListener('visibilitychange', onVis)

  return {
    trigger,
    detach: () => {
      clearRetry()
      ta?.removeEventListener('focus', onFocus)
      ta?.removeEventListener('compositionstart', onCompStart)
      ta?.removeEventListener('compositionend', onCompEnd)
      el.removeEventListener('pointerdown', onPointerDown, true)
      window.removeEventListener('focus', onWindowFocus)
      document.removeEventListener('visibilitychange', onVis)
    },
  }
}
