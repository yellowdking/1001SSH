import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('@xterm/xterm', () => ({ Terminal: vi.fn() }))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: vi.fn() }))
vi.mock('@xterm/addon-web-links', () => ({ WebLinksAddon: vi.fn() }))
vi.mock('@xterm/addon-search', () => ({ SearchAddon: vi.fn() }))
vi.mock('@xterm/addon-unicode11', () => ({ Unicode11Addon: vi.fn() }))
vi.mock('../../shared/utils/errors', async () => {
  const actual = await vi.importActual<typeof import('../../shared/utils/errors')>('../../shared/utils/errors')
  return {
    ...actual,
    copyToClipboard: vi.fn(() => Promise.resolve(true)),
    readFromClipboard: vi.fn(() => Promise.resolve('clipboard-payload')),
  }
})

import type { Terminal } from '@xterm/xterm'
import type { CompletionItem } from '../../types'
import { MAC_TERMINAL_FONT, WIN_TERMINAL_FONT, resolveTerminalFontFamily } from './terminalTheme'
import { copyToClipboard, readFromClipboard } from '../../shared/utils/errors'
import { api } from '../../wailsApi'
import { attachOsc7Handler, attachRightClickPasteGuard, attachTerminalImeGuard, attachTerminalInputHandlers, parseOsc7PosixPath, syncTerminalImeAttrs } from './terminalHandlers'

interface WheelDispatchOpts {
  deltaMode?: number
  deltaX?: number
  wheelDeltaY?: number
}

function createMockTerminal(options?: {
  bufferType?: 'normal' | 'alternate'
  mouseTrackingMode?: string
  applicationCursorKeysMode?: boolean
  selection?: string
  fontSize?: number
}) {
  let wheelHandler: ((ev: WheelEvent) => boolean) | null = null
  let keyHandler: ((ev: KeyboardEvent) => boolean) | null = null
  let bufferChangeListeners: Array<(buf: { type: string }) => void> = []
  let currentSelection = options?.selection ?? ''
  const scrollLines = vi.fn()
  const clear = vi.fn()
  const selectAll = vi.fn()
  const focus = vi.fn()
  const attrs = new Map<string, string>()

  const textarea = {
    setAttribute: vi.fn((k: string, v: string) => {
      attrs.set(k, v)
    }),
    removeAttribute: vi.fn((k: string) => {
      attrs.delete(k)
    }),
    getAttribute: (k: string) => attrs.get(k) ?? null,
  }

  const activeBuf = { type: options?.bufferType ?? 'normal' }
  const modes = {
    mouseTrackingMode: options?.mouseTrackingMode ?? 'none',
    applicationCursorKeysMode: options?.applicationCursorKeysMode ?? false,
  }

  const term = {
    options: { fontSize: options?.fontSize ?? 14 },
    rows: 24,
    buffer: {
      active: activeBuf,
      onBufferChange: vi.fn((cb: (buf: { type: string }) => void) => {
        bufferChangeListeners.push(cb)
        return {
          dispose: () => {
            bufferChangeListeners = bufferChangeListeners.filter((fn) => fn !== cb)
          },
        }
      }),
    },
    modes,
    textarea,
    scrollLines,
    clear,
    selectAll,
    focus,
    hasSelection: vi.fn(() => currentSelection.length > 0),
    getSelection: vi.fn(() => currentSelection),
    attachCustomWheelEventHandler: vi.fn((fn: (ev: WheelEvent) => boolean) => {
      wheelHandler = fn
    }),
    attachCustomKeyEventHandler: vi.fn((fn: (ev: KeyboardEvent) => boolean) => {
      keyHandler = fn
    }),
  } as unknown as Terminal

  return {
    term,
    attrs,
    scrollLines,
    clear,
    selectAll,
    focus,
    modes,
    setBufferType: (type: 'normal' | 'alternate') => {
      activeBuf.type = type
      for (const fn of bufferChangeListeners) fn(activeBuf)
    },
    setSelection: (s: string) => {
      currentSelection = s
    },
    dispatchWheel: (deltaY: number, modeOrOpts: number | WheelDispatchOpts = 0) => {
      const opts: WheelDispatchOpts =
        typeof modeOrOpts === 'number' ? { deltaMode: modeOrOpts } : modeOrOpts
      const preventDefault = vi.fn()
      const res = wheelHandler!({
        deltaY,
        deltaX: opts.deltaX ?? 0,
        deltaMode: opts.deltaMode ?? 0,
        wheelDeltaY: opts.wheelDeltaY,
        preventDefault,
      } as unknown as WheelEvent)
      return { res, preventDefault }
    },
    dispatchKey: (overrides: Partial<KeyboardEvent> & { key: string }) => {
      const preventDefault = vi.fn()
      const ev = {
        type: 'keydown',
        isComposing: false,
        keyCode: 0,
        ctrlKey: false,
        metaKey: false,
        altKey: false,
        shiftKey: false,
        preventDefault,
        ...overrides,
      } as unknown as KeyboardEvent
      const res = keyHandler!(ev)
      return { res, preventDefault }
    },
  }
}

describe('terminalHandlers & wailsApi file-drop multiplexing', () => {
  afterEach(() => {
    vi.useRealTimers()
  })

  it('passes through IME composition key events even when autocomplete suggestions are open', () => {
    const mock = createMockTerminal({ bufferType: 'normal' })
    const onMoveSelection = vi.fn()
    const onApplySelected = vi.fn()
    const onClearSuggestions = vi.fn()
    const suggestionsRef = {
      current: [{ command: 'ls -la', description: '', category: '', source: 'history', insertText: 'ls -la', score: 1 }] as CompletionItem[],
    }

    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText: vi.fn(),
      suggestionsRef,
      onOpenSearch: vi.fn(),
      onMoveSelection,
      onApplySelected,
      onClearSuggestions,
      isMac: false,
    })

    expect(mock.dispatchKey({ key: 'ArrowDown', isComposing: true }).res).toBe(true)
    expect(mock.dispatchKey({ key: 'Tab', keyCode: 229 }).res).toBe(true)
    expect(mock.dispatchKey({ key: 'Escape', isComposing: true }).res).toBe(true)
    expect(onMoveSelection).not.toHaveBeenCalled()
    expect(onApplySelected).not.toHaveBeenCalled()
    expect(onClearSuggestions).not.toHaveBeenCalled()
    h.detach()
  })

  it('intercepts Ctrl+F and autocomplete navigation only in normal buffer', () => {
    const origNav = globalThis.navigator
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        platform: 'MacIntel',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15',
      },
    })
    try {
      const mock = createMockTerminal({ bufferType: 'normal' })
      const onOpenSearch = vi.fn()
      const onMoveSelection = vi.fn()
      const onApplySelected = vi.fn()
      const onClearSuggestions = vi.fn()
      const suggestionsRef = {
        current: [{ command: 'git status', description: '', category: '', source: 'builtin', insertText: 'git status', score: 10 }] as CompletionItem[],
      }

      const h = attachTerminalInputHandlers({
        term: mock.term,
        enqueueWrite: vi.fn(),
        pasteText: vi.fn(),
        suggestionsRef,
        onOpenSearch,
        onMoveSelection,
        onApplySelected,
        onClearSuggestions,
        isMac: false,
      })

      const searchRes = mock.dispatchKey({ key: 'f', ctrlKey: true })
      expect(searchRes.res).toBe(false)
      expect(searchRes.preventDefault).toHaveBeenCalledTimes(1)
      expect(onOpenSearch).toHaveBeenCalledTimes(1)

      expect(mock.dispatchKey({ key: 'ArrowDown' }).res).toBe(false)
      expect(onMoveSelection).toHaveBeenCalledWith(1)

      expect(mock.dispatchKey({ key: 'ArrowUp' }).res).toBe(false)
      expect(onMoveSelection).toHaveBeenCalledWith(-1)

      expect(mock.dispatchKey({ key: 'Tab' }).res).toBe(false)
      expect(onApplySelected).toHaveBeenCalledTimes(1)

      expect(mock.dispatchKey({ key: 'Escape' }).res).toBe(false)
      expect(onClearSuggestions).toHaveBeenCalledTimes(1)

      // In alternate screen, autocomplete keys must pass through to TUI app
      mock.setBufferType('alternate')
      expect(mock.dispatchKey({ key: 'ArrowDown' }).res).toBe(true)
      expect(mock.dispatchKey({ key: 'Tab' }).res).toBe(true)
      expect(onMoveSelection).toHaveBeenCalledTimes(2)
      expect(onApplySelected).toHaveBeenCalledTimes(1)
      h.detach()

      // When inside tmux alternate screen (isTuiSuppressed() === false), autocomplete keys stay active!
      let tuiSuppressed = false
      const hTmux = attachTerminalInputHandlers({
        term: mock.term,
        enqueueWrite: vi.fn(),
        pasteText: vi.fn(),
        suggestionsRef,
        isTuiSuppressed: () => tuiSuppressed,
        onOpenSearch,
        onMoveSelection,
        onApplySelected,
        onClearSuggestions,
        isMac: false,
      })
      expect(mock.dispatchKey({ key: 'Tab' }).res).toBe(false)
      expect(onApplySelected).toHaveBeenCalledTimes(2)
      // Entering inner vim/htop inside tmux (DECCKM ?1h -> tuiSuppressed = true) passes Tab through!
      tuiSuppressed = true
      expect(mock.dispatchKey({ key: 'Tab' }).res).toBe(true)
      expect(onApplySelected).toHaveBeenCalledTimes(2)
      hTmux.detach()
    } finally {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: origNav })
    }
  })

  it('supports macOS Cmd+C (only when term.hasSelection()) and Cmd+V paste', async () => {
    vi.mocked(copyToClipboard).mockClear()
    vi.mocked(readFromClipboard).mockClear()

    const mock = createMockTerminal({ selection: '' })
    const pasteText = vi.fn()
    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText,
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: true,
    })

    // Cmd+C without selection passes through without copying
    const emptyCopy = mock.dispatchKey({ key: 'c', metaKey: true })
    expect(emptyCopy.res).toBe(true)
    expect(copyToClipboard).not.toHaveBeenCalled()

    // Cmd+C with selection copies and consumes keydown
    mock.setSelection('selected-ssh-output')
    const selCopy = mock.dispatchKey({ key: 'c', metaKey: true })
    expect(selCopy.res).toBe(false)
    expect(selCopy.preventDefault).toHaveBeenCalledTimes(1)
    expect(copyToClipboard).toHaveBeenCalledWith('selected-ssh-output')

    // Cmd+V pastes from clipboard when ctrlKey/altKey are false
    const pasteRes = mock.dispatchKey({ key: 'v', metaKey: true })
    expect(pasteRes.res).toBe(false)
    expect(pasteRes.preventDefault).toHaveBeenCalledTimes(1)
    await Promise.resolve()
    expect(readFromClipboard).toHaveBeenCalledTimes(1)
    expect(pasteText).toHaveBeenCalledWith('clipboard-payload')

    // Cmd+Alt+V is not treated as plain Cmd+V
    expect(mock.dispatchKey({ key: 'v', metaKey: true, altKey: true }).res).toBe(true)

    // Cmd+K clears terminal and Cmd+A selects all
    const clearRes = mock.dispatchKey({ key: 'k', metaKey: true })
    expect(clearRes.res).toBe(false)
    expect(clearRes.preventDefault).toHaveBeenCalledTimes(1)
    expect(mock.clear).toHaveBeenCalledTimes(1)

    const selAllRes = mock.dispatchKey({ key: 'a', metaKey: true })
    expect(selAllRes.res).toBe(false)
    expect(selAllRes.preventDefault).toHaveBeenCalledTimes(1)
    expect(mock.selectAll).toHaveBeenCalledTimes(1)
    h.detach()
  })

  it('multiplexes global Wails OnFileDrop across multiple subscribers without premature OnFileDropOff', () => {
    let registeredCb: ((x: number, y: number, paths: string[]) => void) | null = null
    const onFileDrop = vi.fn((cb: (x: number, y: number, paths: string[]) => void) => {
      registeredCb = cb
    })
    const onFileDropOff = vi.fn()
    ;(globalThis as unknown as { window: Window }).window = {
      runtime: {
        EventsOn: vi.fn(() => () => {}),
        OnFileDrop: onFileDrop,
        OnFileDropOff: onFileDropOff,
      },
    } as unknown as Window

    const subA = vi.fn()
    const subB = vi.fn()
    const unsubA = api.onFileDrop(subA)
    const unsubB = api.onFileDrop(subB)

    expect(onFileDrop).toHaveBeenCalledTimes(1)
    registeredCb!(0, 0, ['/tmp/a.txt'])
    expect(subA).toHaveBeenCalledWith(['/tmp/a.txt'], 0, 0)
    expect(subB).toHaveBeenCalledWith(['/tmp/a.txt'], 0, 0)

    // Unsubscribing A must NOT invoke OnFileDropOff while B is still subscribed
    unsubA()
    expect(onFileDropOff).not.toHaveBeenCalled()
    registeredCb!(12, 34, ['/tmp/b.txt'])
    expect(subA).toHaveBeenCalledTimes(1)
    expect(subB).toHaveBeenCalledWith(['/tmp/b.txt'], 12, 34)

    // Unsubscribing the last subscriber calls OnFileDropOff cleanly
    unsubB()
    expect(onFileDropOff).toHaveBeenCalledTimes(1)
  })

  it('maps 1 physical Windows WebView2 mouse wheel notch (100px / 120px / PerMonitorV2 DPI / 1-line) to exactly 1 step', () => {
    vi.useFakeTimers()
    const mock = createMockTerminal({ bufferType: 'normal', mouseTrackingMode: 'none' })
    const enqueueWrite = vi.fn()
    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: false,
    })

    // Normal buffer: 1 Windows wheel click (deltaMode=0, deltaY=100, wheelDeltaY=-120) -> 1 line (NOT 6!)
    expect(mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 }).res).toBe(false)
    expect(mock.scrollLines).toHaveBeenCalledTimes(1)
    expect(mock.scrollLines).toHaveBeenLastCalledWith(1)

    // Synthetic DOM_DELTA_PIXEL without wheelDeltaY (deltaY=120) -> 1 line
    expect(mock.dispatchWheel(-120, { deltaMode: 0 }).res).toBe(false)
    expect(mock.scrollLines).toHaveBeenLastCalledWith(-1)

    // Alternate screen (GNU nano without mouse tracking):
    mock.setBufferType('alternate')

    // 1st click: standard 100px notch -> exactly 1 '\x1b[B'
    mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 })
    expect(enqueueWrite).toHaveBeenCalledTimes(1)
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1b[B')

    // Advance past 16ms frame cooldown: no extra arrows queued
    vi.advanceTimersByTime(20)
    expect(enqueueWrite).toHaveBeenCalledTimes(1)

    // PerMonitorV2 DPI-scaled 100.00001px notch -> 1 '\x1b[B'
    mock.dispatchWheel(100.00001, { deltaMode: 0, wheelDeltaY: -120 })
    expect(enqueueWrite).toHaveBeenCalledTimes(2)
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1b[B')

    vi.advanceTimersByTime(20)

    // Windows 1-line wheel setting (deltaY=33.333, wheelDeltaY=120) -> 1 '\x1b[A'
    mock.dispatchWheel(-33.333, { deltaMode: 0, wheelDeltaY: 120 })
    expect(enqueueWrite).toHaveBeenCalledTimes(3)
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1b[A')

    h.detach()
  })

  it('paces multi-step alt-screen scrolling at 60fps (1 arrow per 16ms) and cancels immediately on direction flip, normal buffer, or detach', () => {
    vi.useFakeTimers()
    const mock = createMockTerminal({ bufferType: 'alternate', mouseTrackingMode: 'none' })
    const enqueueWrite = vi.fn()
    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: false,
    })

    // Multi-step wheel event (-3 lines): emits 1st arrow at t=0ms, 2nd at t=16ms, 3rd at t=32ms (zero coalesced '\x1b[A\x1b[A\x1b[A')
    expect(mock.dispatchWheel(-3, { deltaMode: 1 }).res).toBe(false)
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A']])

    vi.advanceTimersByTime(16)
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A'], ['\x1b[A']])

    vi.advanceTimersByTime(16)
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A'], ['\x1b[A'], ['\x1b[A']])

    vi.advanceTimersByTime(32)
    expect(enqueueWrite).toHaveBeenCalledTimes(3)

    // Direction reversal at t=8ms cancels queued upward arrows and fires downward arrow immediately at t=8ms
    enqueueWrite.mockClear()
    mock.dispatchWheel(-4, { deltaMode: 1 })
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A']])

    vi.advanceTimersByTime(8)
    mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 })
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A'], ['\x1b[B']])

    vi.advanceTimersByTime(64)
    expect(enqueueWrite.mock.calls).toEqual([['\x1b[A'], ['\x1b[B']])

    // Exiting nano to normal buffer cancels queued arrows so zero arrows leak into shell history
    enqueueWrite.mockClear()
    mock.dispatchWheel(4, { deltaMode: 1 })
    expect(enqueueWrite).toHaveBeenCalledTimes(1)
    mock.setBufferType('normal')
    vi.advanceTimersByTime(100)
    expect(enqueueWrite).toHaveBeenCalledTimes(1)

    // detach() also cancels pending pacer timers immediately
    mock.setBufferType('alternate')
    enqueueWrite.mockClear()
    mock.dispatchWheel(4, { deltaMode: 1 })
    expect(enqueueWrite).toHaveBeenCalledTimes(1)
    h.detach()
    vi.advanceTimersByTime(100)
    expect(enqueueWrite).toHaveBeenCalledTimes(1)
  })

  it('honors DECCKM applicationCursorKeysMode (\\x1bOA / \\x1bOB) and passes through when mouseTrackingMode !== none', () => {
    vi.useFakeTimers()
    const mock = createMockTerminal({
      bufferType: 'alternate',
      mouseTrackingMode: 'none',
      applicationCursorKeysMode: true,
    })
    const enqueueWrite = vi.fn()
    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: false,
    })

    mock.dispatchWheel(-100, { deltaMode: 0, wheelDeltaY: 120 })
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1bOA')

    vi.advanceTimersByTime(20)
    mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 })
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1bOB')

    mock.modes.applicationCursorKeysMode = false
    vi.advanceTimersByTime(20)
    mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 })
    expect(enqueueWrite).toHaveBeenLastCalledWith('\x1b[B')

    // Mouse tracking mode enabled (e.g. nano -m / vim mouse=a): passes wheel through to xterm
    mock.modes.mouseTrackingMode = 'sgr'
    expect(mock.dispatchWheel(100, { deltaMode: 0, wheelDeltaY: -120 }).res).toBe(true)
    expect(enqueueWrite).toHaveBeenCalledTimes(3)

    h.detach()
  })

  it('preserves macOS 16px Magic Trackpad micro-delta guard (isMac: true) and Windows 33px smooth wheel scale (isMac: false)', () => {
    vi.useFakeTimers()

    // 1. macOS Magic Trackpad (isMac: true -> pxPerLine = 16px)
    const macMock = createMockTerminal({ bufferType: 'alternate', mouseTrackingMode: 'none' })
    const macWrite = vi.fn()
    const macHandler = attachTerminalInputHandlers({
      term: macMock.term,
      enqueueWrite: macWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: true,
    })

    // 1px..5px micro-deltas do NOT fire prematurely
    macMock.dispatchWheel(5, { deltaMode: 0, wheelDeltaY: -15 })
    macMock.dispatchWheel(5, { deltaMode: 0, wheelDeltaY: -15 })
    macMock.dispatchWheel(5, { deltaMode: 0, wheelDeltaY: -15 })
    expect(macWrite).not.toHaveBeenCalled()

    // Reaching 16px emits 1 arrow
    macMock.dispatchWheel(2, { deltaMode: 0, wheelDeltaY: -6 })
    expect(macWrite).toHaveBeenCalledTimes(1)
    expect(macWrite).toHaveBeenLastCalledWith('\x1b[B')

    // Locked trackpadGesture prevents mid-swipe deltaY=96, wheelDeltaY=-120 frame from collapsing to 1 discrete notch
    vi.advanceTimersByTime(20)
    macWrite.mockClear()
    macMock.dispatchWheel(96, { deltaMode: 0, wheelDeltaY: -120 }) // (1 + 96) / 16 = 6 paced steps
    expect(macWrite).toHaveBeenCalledTimes(1)
    vi.advanceTimersByTime(16 * 6)
    expect(macWrite).toHaveBeenCalledTimes(6)
    macHandler.detach()

    // 2. Windows high-res smooth wheel / Precision Touchpad (isMac: false -> pxPerLine = 33px)
    const winMock = createMockTerminal({ bufferType: 'alternate', mouseTrackingMode: 'none' })
    const winWrite = vi.fn()
    const winHandler = attachTerminalInputHandlers({
      term: winMock.term,
      enqueueWrite: winWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: false,
    })

    // 4 micro-events of 25px (total 100px, wheelDeltaY=-30): 3 lines total, paced 1 arrow per 16ms frame
    winMock.dispatchWheel(25, { deltaMode: 0, wheelDeltaY: -30 })
    expect(winWrite).not.toHaveBeenCalled()
    winMock.dispatchWheel(25, { deltaMode: 0, wheelDeltaY: -30 })
    expect(winWrite).toHaveBeenCalledTimes(1)
    winMock.dispatchWheel(25, { deltaMode: 0, wheelDeltaY: -30 })
    winMock.dispatchWheel(25, { deltaMode: 0, wheelDeltaY: -30 })
    // Still 1 synchronous write before 16ms timer ticks
    expect(winWrite).toHaveBeenCalledTimes(1)
    vi.advanceTimersByTime(16)
    expect(winWrite).toHaveBeenCalledTimes(2)
    vi.advanceTimersByTime(16)
    expect(winWrite).toHaveBeenCalledTimes(3)
    vi.advanceTimersByTime(32)
    expect(winWrite).toHaveBeenCalledTimes(3)
    winHandler.detach()
  })

  it('suppresses plain right-click mousedown/mouseup in capture phase so SGR mouse reporting never jumps cursor before paste', () => {
    type ListenerEntry = { type: string; fn: (e: MouseEvent) => void; capture: boolean }
    const listeners: ListenerEntry[] = []
    const el = {
      addEventListener: vi.fn((type: string, fn: (e: MouseEvent) => void, capture = false) => {
        listeners.push({ type, fn, capture: Boolean(capture) })
      }),
      removeEventListener: vi.fn((type: string, fn: (e: MouseEvent) => void, capture = false) => {
        const idx = listeners.findIndex(
          (l) => l.type === type && l.fn === fn && l.capture === Boolean(capture)
        )
        if (idx >= 0) listeners.splice(idx, 1)
      }),
    } as unknown as HTMLElement

    const focus = vi.fn()
    const xtermMouseReporter = vi.fn()
    // Simulate xterm's inner bubble/target mouse-reporting listener attached after capture phase
    el.addEventListener('mousedown', xtermMouseReporter, false)
    el.addEventListener('mouseup', xtermMouseReporter, false)

    const guard = attachRightClickPasteGuard(el, { focus })

    const fireMouse = (type: 'mousedown' | 'mouseup', button: number, mods?: { shiftKey?: boolean; altKey?: boolean }) => {
      let stopped = false
      const preventDefault = vi.fn()
      const stopPropagation = vi.fn(() => {
        stopped = true
      })
      const ev = {
        type,
        button,
        shiftKey: mods?.shiftKey ?? false,
        altKey: mods?.altKey ?? false,
        preventDefault,
        stopPropagation,
      } as unknown as MouseEvent
      for (const l of [...listeners].filter((x) => x.type === type && x.capture)) {
        l.fn(ev)
      }
      if (!stopped) {
        for (const l of [...listeners].filter((x) => x.type === type && !x.capture)) {
          l.fn(ev)
        }
      }
      return { preventDefault, stopPropagation }
    }

    // Plain right-click (button === 2): suppressed before reaching xterm mouse reporter!
    const down2 = fireMouse('mousedown', 2)
    const up2 = fireMouse('mouseup', 2)
    expect(down2.preventDefault).toHaveBeenCalledTimes(1)
    expect(down2.stopPropagation).toHaveBeenCalledTimes(1)
    expect(up2.preventDefault).toHaveBeenCalledTimes(1)
    expect(up2.stopPropagation).toHaveBeenCalledTimes(1)
    expect(focus).toHaveBeenCalledTimes(2)
    expect(xtermMouseReporter).not.toHaveBeenCalled()

    // Left-click (button === 0) and Shift+RightClick still reach xterm
    fireMouse('mousedown', 0)
    fireMouse('mousedown', 2, { shiftKey: true })
    fireMouse('mousedown', 2, { altKey: true })
    expect(xtermMouseReporter).toHaveBeenCalledTimes(3)

    // detach() removes capture listeners cleanly
    guard.detach()
    xtermMouseReporter.mockClear()
    fireMouse('mousedown', 2)
    expect(xtermMouseReporter).toHaveBeenCalledTimes(1)
  })

  it('normalizes legacy v1.6.0/v1.7.0 macOS-first saved font strings to Windows-first stack on non-Mac platforms', () => {
    for (const legacy of [
      '',
      '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "JetBrains Mono", "Consolas", monospace',
      '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "JetBrains Mono", "Consolas", "Courier New", monospace',
      '"SF Mono", "Menlo", "Monaco", "Cascadia Mono", "Consolas", "Courier New", monospace',
    ]) {
      expect(resolveTerminalFontFamily(legacy, false)).toBe(WIN_TERMINAL_FONT)
    }
    expect(resolveTerminalFontFamily('"Fira Code", monospace', false)).toBe('"Fira Code", monospace')
    expect(resolveTerminalFontFamily('', true)).toBe(MAC_TERMINAL_FONT)
  })

  it('toggles terminal textarea IME attributes cleanly on Windows and skips Windows-only IME/IPC churn on macOS', () => {
    const mock = createMockTerminal()
    syncTerminalImeAttrs(mock.term, true, false)
    expect(mock.attrs.get('inputmode')).toBe('url')
    expect(mock.attrs.get('lang')).toBe('en')
    expect(mock.attrs.get('autocapitalize')).toBe('off')
    expect(mock.attrs.get('spellcheck')).toBe('false')

    syncTerminalImeAttrs(mock.term, false, false)
    expect(mock.attrs.has('inputmode')).toBe(false)
    expect(mock.attrs.has('lang')).toBe(false)

    // macOS: sets autocapitalize/spellcheck=false without inputmode="url"/lang="en" or SwitchTerminalIME IPC
    syncTerminalImeAttrs(mock.term, true, true)
    expect(mock.attrs.has('inputmode')).toBe(false)
    expect(mock.attrs.has('lang')).toBe(false)
    expect(mock.attrs.get('autocapitalize')).toBe('off')
    expect(mock.attrs.get('spellcheck')).toBe('false')

    const SwitchTerminalIME = vi.fn().mockResolvedValue(undefined)
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SwitchTerminalIME } } },
    }
    const el = { addEventListener: vi.fn(), removeEventListener: vi.fn() } as unknown as HTMLElement
    const ime = attachTerminalImeGuard(el, mock.term, () => true, () => true, true)
    ime.trigger(true)
    expect(el.addEventListener).not.toHaveBeenCalled()
    expect(SwitchTerminalIME).not.toHaveBeenCalled()
    ime.detach()
  })

  it('binds search to Cmd+F on macOS while passing Ctrl+F (^F) through to terminal', () => {
    const mock = createMockTerminal({ bufferType: 'normal' })
    const onOpenSearch = vi.fn()
    const h = attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch,
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
      isMac: true,
    })

    // Ctrl+F on macOS passes through to shell/nano/tmux as ^F
    const ctrlF = mock.dispatchKey({ key: 'f', ctrlKey: true })
    expect(ctrlF.res).toBe(true)
    expect(ctrlF.preventDefault).not.toHaveBeenCalled()
    expect(onOpenSearch).not.toHaveBeenCalled()

    // Cmd+F on macOS opens search
    const cmdF = mock.dispatchKey({ key: 'f', metaKey: true })
    expect(cmdF.res).toBe(false)
    expect(cmdF.preventDefault).toHaveBeenCalledTimes(1)
    expect(onOpenSearch).toHaveBeenCalledTimes(1)
    h.detach()
  })

  it('parses OSC 7 file://host/path URLs and registers xterm OSC 7 handler cleanly', () => {
    expect(parseOsc7PosixPath('file://prod-node-01/var/log/nginx')).toBe('/var/log/nginx')
    expect(parseOsc7PosixPath('file:///Users/me/My%20Project/build/../dist/')).toBe('/Users/me/My Project/dist')
    expect(parseOsc7PosixPath('/srv/%E4%B8%AD%E6%96%87/app')).toBe('/srv/中文/app')
    expect(parseOsc7PosixPath('')).toBeNull()
    expect(parseOsc7PosixPath('relative/path')).toBeNull()

    let oscCb: ((data: string) => boolean) | null = null
    const dispose = vi.fn()
    const termWithParser = {
      parser: {
        registerOscHandler: vi.fn((ident: number, cb: (data: string) => boolean) => {
          expect(ident).toBe(7)
          oscCb = cb
          return { dispose }
        }),
      },
    } as unknown as Pick<Terminal, 'parser'>

    const got: string[] = []
    const sub = attachOsc7Handler(termWithParser, (p) => got.push(p))
    expect(oscCb).not.toBeNull()
    expect(oscCb!('file://web-01/opt/deploy%20dir/releases')).toBe(false)
    expect(got).toEqual(['/opt/deploy dir/releases'])
    sub.dispose()
    expect(dispose).toHaveBeenCalledTimes(1)
  })
})
