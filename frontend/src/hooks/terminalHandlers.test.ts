import { describe, expect, it, vi } from 'vitest'

vi.mock('@xterm/xterm', () => ({ Terminal: vi.fn() }))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: vi.fn() }))
vi.mock('@xterm/addon-web-links', () => ({ WebLinksAddon: vi.fn() }))
vi.mock('@xterm/addon-search', () => ({ SearchAddon: vi.fn() }))
vi.mock('@xterm/addon-unicode11', () => ({ Unicode11Addon: vi.fn() }))
vi.mock('../utils/errors', async () => {
  const actual = await vi.importActual<typeof import('../utils/errors')>('../utils/errors')
  return {
    ...actual,
    copyToClipboard: vi.fn(() => Promise.resolve(true)),
    readFromClipboard: vi.fn(() => Promise.resolve('clipboard-payload')),
  }
})

import type { Terminal } from '@xterm/xterm'
import type { CompletionItem } from '../types'
import { copyToClipboard, readFromClipboard } from '../utils/errors'
import { api } from '../wailsApi'
import { attachTerminalInputHandlers, syncTerminalImeAttrs } from './terminalHandlers'

function createMockTerminal(options?: {
  bufferType?: 'normal' | 'alternate'
  mouseTrackingMode?: string
  selection?: string
}) {
  let wheelHandler: ((ev: WheelEvent) => boolean) | null = null
  let keyHandler: ((ev: KeyboardEvent) => boolean) | null = null
  let currentSelection = options?.selection ?? ''
  const scrollLines = vi.fn()
  const clear = vi.fn()
  const selectAll = vi.fn()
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

  const term = {
    options: { fontSize: 14 },
    rows: 24,
    buffer: { active: { type: options?.bufferType ?? 'normal' } },
    modes: { mouseTrackingMode: options?.mouseTrackingMode ?? 'none' },
    textarea,
    scrollLines,
    clear,
    selectAll,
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
    setSelection: (s: string) => {
      currentSelection = s
    },
    dispatchWheel: (deltaY: number, deltaMode = 1) => {
      const preventDefault = vi.fn()
      const res = wheelHandler!({ deltaY, deltaMode, preventDefault } as unknown as WheelEvent)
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
  it('passes through IME composition key events even when autocomplete suggestions are open', () => {
    const mock = createMockTerminal({ bufferType: 'normal' })
    const onMoveSelection = vi.fn()
    const onApplySelected = vi.fn()
    const onClearSuggestions = vi.fn()
    const suggestionsRef = {
      current: [{ command: 'ls -la', description: '', category: '', source: 'history', insertText: 'ls -la', score: 1 }] as CompletionItem[],
    }

    attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText: vi.fn(),
      suggestionsRef,
      onOpenSearch: vi.fn(),
      onMoveSelection,
      onApplySelected,
      onClearSuggestions,
    })

    expect(mock.dispatchKey({ key: 'ArrowDown', isComposing: true }).res).toBe(true)
    expect(mock.dispatchKey({ key: 'Tab', keyCode: 229 }).res).toBe(true)
    expect(mock.dispatchKey({ key: 'Escape', isComposing: true }).res).toBe(true)
    expect(onMoveSelection).not.toHaveBeenCalled()
    expect(onApplySelected).not.toHaveBeenCalled()
    expect(onClearSuggestions).not.toHaveBeenCalled()
  })

  it('intercepts Ctrl+F and autocomplete navigation only in normal buffer', () => {
    const mock = createMockTerminal({ bufferType: 'normal' })
    const onOpenSearch = vi.fn()
    const onMoveSelection = vi.fn()
    const onApplySelected = vi.fn()
    const onClearSuggestions = vi.fn()
    const suggestionsRef = {
      current: [{ command: 'git status', description: '', category: '', source: 'builtin', insertText: 'git status', score: 10 }] as CompletionItem[],
    }

    attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText: vi.fn(),
      suggestionsRef,
      onOpenSearch,
      onMoveSelection,
      onApplySelected,
      onClearSuggestions,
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
    ;(mock.term.buffer.active as { type: string }).type = 'alternate'
    expect(mock.dispatchKey({ key: 'ArrowDown' }).res).toBe(true)
    expect(mock.dispatchKey({ key: 'Tab' }).res).toBe(true)
    expect(onMoveSelection).toHaveBeenCalledTimes(2)
    expect(onApplySelected).toHaveBeenCalledTimes(1)
  })

  it('supports macOS Cmd+C (only when term.hasSelection()) and Cmd+V paste', async () => {
    vi.mocked(copyToClipboard).mockClear()
    vi.mocked(readFromClipboard).mockClear()

    const mock = createMockTerminal({ selection: '' })
    const pasteText = vi.fn()
    attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite: vi.fn(),
      pasteText,
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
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
    expect(subA).toHaveBeenCalledWith(['/tmp/a.txt'])
    expect(subB).toHaveBeenCalledWith(['/tmp/a.txt'])

    // Unsubscribing A must NOT invoke OnFileDropOff while B is still subscribed
    unsubA()
    expect(onFileDropOff).not.toHaveBeenCalled()
    registeredCb!(0, 0, ['/tmp/b.txt'])
    expect(subA).toHaveBeenCalledTimes(1)
    expect(subB).toHaveBeenCalledWith(['/tmp/b.txt'])

    // Unsubscribing the last subscriber calls OnFileDropOff cleanly
    unsubB()
    expect(onFileDropOff).toHaveBeenCalledTimes(1)
  })

  it('handles wheel scrolling with pixel accumulation, line delta, batched alt-screen arrows, and mouse-tracking passthrough', () => {
    const mock = createMockTerminal({ bufferType: 'normal', mouseTrackingMode: 'none' })
    const enqueueWrite = vi.fn()
    attachTerminalInputHandlers({
      term: mock.term,
      enqueueWrite,
      pasteText: vi.fn(),
      suggestionsRef: { current: [] },
      onOpenSearch: vi.fn(),
      onMoveSelection: vi.fn(),
      onApplySelected: vi.fn(),
      onClearSuggestions: vi.fn(),
    })

    // DOM_DELTA_PIXEL (mode=0): small trackpad deltas accumulate until >= 16px (round(14 * 1.15))
    expect(mock.dispatchWheel(5, 0).res).toBe(false)
    expect(mock.scrollLines).not.toHaveBeenCalled()
    expect(mock.dispatchWheel(6, 0).res).toBe(false)
    expect(mock.scrollLines).not.toHaveBeenCalled()
    expect(mock.dispatchWheel(7, 0).res).toBe(false)
    expect(mock.scrollLines).toHaveBeenCalledWith(1)

    // Direction reversal resets pixel remainder immediately
    mock.scrollLines.mockClear()
    expect(mock.dispatchWheel(-16, 0).res).toBe(false)
    expect(mock.scrollLines).toHaveBeenCalledWith(-1)

    // DOM_DELTA_LINE (mode=1): multi-line wheel spin honors deltaY magnitude
    mock.scrollLines.mockClear()
    const normalDown = mock.dispatchWheel(3, 1)
    expect(normalDown.res).toBe(false)
    expect(mock.scrollLines).toHaveBeenCalledWith(3)

    // Alternate screen without mouse tracking batches arrow sequences in a single write
    ;(mock.term.buffer.active as { type: string }).type = 'alternate'
    const altUp = mock.dispatchWheel(-3, 1)
    expect(altUp.res).toBe(false)
    expect(enqueueWrite).toHaveBeenCalledWith('\x1b[A\x1b[A\x1b[A')

    ;(mock.term.modes as { mouseTrackingMode: string }).mouseTrackingMode = 'any'
    const altMouse = mock.dispatchWheel(3, 1)
    expect(altMouse.res).toBe(true)
  })

  it('toggles terminal textarea IME attributes cleanly', () => {
    const mock = createMockTerminal()
    syncTerminalImeAttrs(mock.term, true)
    expect(mock.attrs.get('inputmode')).toBe('url')
    expect(mock.attrs.get('lang')).toBe('en')
    expect(mock.attrs.get('spellcheck')).toBe('false')

    syncTerminalImeAttrs(mock.term, false)
    expect(mock.attrs.has('inputmode')).toBe(false)
    expect(mock.attrs.has('lang')).toBe(false)
  })
})
