import type { Terminal } from '@xterm/xterm'
import type { CompletionItem } from '../../types'

export const MAX_AUTOCOMPLETE_SUGGESTIONS = 8

export type CompletionBadgeCategory =
  | '目录'
  | '文件'
  | '容器'
  | '镜像'
  | '服务'
  | '编排'
  | '分支'
  | '会话'
  | '端口'
  | '区域'
  | '参数'
  | '命令'
  | '快捷'
  | '远端命令'
  | '本机历史'
  | '历史'

/**
 * Resolves a concise category badge label for a CompletionItem.
 */
export function resolveCompletionCategoryBadge(item: Pick<CompletionItem, 'source' | 'category'>): CompletionBadgeCategory {
  if (item.source === 'dir') return '目录'
  if (item.source === 'file') return '文件'
  if (item.source === 'flag') return '参数'
  if (item.source === 'shortcut') return '快捷'
  if (item.source === 'history_local') return '本机历史'
  if (item.source === 'history') return '历史'

  const cat = (item.category || '').trim()
  if (cat === '目录') return '目录'
  if (cat === '文件') return '文件'
  if (cat === '容器' || cat.includes('容器')) return '容器'
  if (cat === '镜像' || cat.includes('镜像')) return '镜像'
  if (cat === '服务' || cat.includes('服务')) {
    if (cat.includes('编排')) return '编排'
    return '服务'
  }
  if (cat === '编排' || cat.toLowerCase().includes('compose') || cat.includes('编排')) return '编排'
  if (cat === '分支' || cat.includes('分支')) return '分支'
  if (cat === '会话' || cat.includes('会话')) return '会话'
  if (cat === '端口' || cat.includes('端口')) return '端口'
  if (cat === '区域' || cat === '地区' || cat === '区域限制' || cat.includes('地区') || cat.includes('区域')) return '区域'
  if (cat === '参数') return '参数'
  if (cat === '快捷') return '快捷'
  if (cat === '远端命令') return '远端命令'
  return '命令'
}

/**
 * Computes the inline ghost suffix hint that `Tab` will complete when `item` is applied
 * on top of `inputLine`. Returns `{ typed, ghost, replacesToken }`.
 */
export function computeGhostCompletionPreview(
  inputLine: string | undefined,
  item: Pick<CompletionItem, 'command' | 'insertText'> | null | undefined
): { typed: string; ghost: string; replacesToken: boolean } {
  if (!item) return { typed: '', ghost: '', replacesToken: false }
  const target = item.insertText || item.command || ''
  const cur = inputLine ?? ''
  if (!cur.trim()) {
    return { typed: '', ghost: target, replacesToken: false }
  }
  const hasLeadingWs = cur.length > 0 && /^\s/.test(cur)
  const leadingWs = hasLeadingWs ? /^\s+/.exec(cur)?.[0] || '' : ''
  const base = hasLeadingWs && !/^\s/.test(target) ? cur.trimStart() : cur
  const delta = computeCompletionInsert(cur, target)
  if (delta.backspaces === 0) {
    return {
      typed: cur,
      ghost: delta.insertText,
      replacesToken: false,
    }
  }
  // Case-insensitive prefix match (e.g. `DOC` -> `docker `)
  if (target.toLowerCase().startsWith(base.toLowerCase()) && [...target].length >= [...base].length) {
    return {
      typed: leadingWs + [...target].slice(0, [...base].length).join(''),
      ghost: [...target].slice([...base].length).join(''),
      replacesToken: true,
    }
  }
  // Fuzzy / abbreviation / replacement match (e.g. `dcu` -> `docker compose up -d`)
  return {
    typed: cur,
    ghost: ` → ${target}`,
    replacesToken: true,
  }
}

/**
 * Computes exact backspaces and suffix text to write into the terminal when selecting
 * an autocomplete suggestion, using Unicode code-point case-sensitive LCP so CJK/emoji
 * filenames and chained commands never over-backspace.
 */
export function computeCompletionInsert(currentLine: string, targetLine: string): {
  backspaces: number
  insertText: string
} {
  const hasLeadingWs = currentLine.length > 0 && /^\s/.test(currentLine)
  const base = hasLeadingWs && !/^\s/.test(targetLine) ? currentLine.trimStart() : currentLine
  if (!base.trim()) {
    return { backspaces: 0, insertText: targetLine }
  }

  const cur = [...base]
  const tgt = [...targetLine]
  let common = 0
  const maxLen = Math.min(cur.length, tgt.length)
  while (common < maxLen && cur[common] === tgt[common]) {
    common++
  }

  return {
    backspaces: cur.length - common,
    insertText: tgt.slice(common).join(''),
  }
}

/**
 * Collapses unquoted whitespace runs to a single space while preserving spaces inside
 * quotes or backslash-escaped spaces (mirrors Go autocomplete normWS).
 */
export function normalizeShellWhitespace(s: string): string {
  let out = ''
  let q = ''
  let esc = false
  let pendingSpace = false
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (esc) {
      if (pendingSpace && out.length > 0) {
        out += ' '
        pendingSpace = false
      }
      out += c
      esc = false
      continue
    }
    if (q) {
      if (q === '"' && c === '\\') {
        esc = true
      } else if (c === q) {
        q = ''
      }
      out += c
      continue
    }
    if (c === ' ' || c === '\t') {
      pendingSpace = true
      continue
    }
    if (pendingSpace && out.length > 0) {
      out += ' '
    }
    pendingSpace = false
    if (c === '\\') {
      esc = true
    } else if (c === "'" || c === '"') {
      q = c
    }
    out += c
  }
  return out
}

/**
 * Splits a shell command line into `(segPrefix, activeSeg)` across unquoted `&&`, `||`, `|&`, `;`, `|`, `&`.
 */
function extractActiveShellSegment(line: string): string {
  let segStart = 0
  let q = ''
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (q) {
      if (c === q) {
        q = ''
      } else if (q === '"' && c === '\\' && i + 1 < line.length) {
        i++
      }
      continue
    }
    if (c === "'" || c === '"') {
      q = c
      continue
    }
    if (c === '\\') {
      i++
      continue
    }
    if ((c === '&' || c === '|') && i + 1 < line.length && (line[i + 1] === c || (c === '|' && line[i + 1] === '&'))) {
      segStart = i + 2
      i++
      continue
    }
    if (
      c === ';' ||
      c === '|' ||
      (c === '&' && (i === 0 || (line[i - 1] !== '>' && line[i - 1] !== '<')) && (i + 1 >= line.length || line[i + 1] !== '>'))
    ) {
      segStart = i + 1
    }
  }
  return line.slice(segStart)
}

/**
 * Extracts the unquoted active token at the end of a shell segment, respecting
 * single quotes, double quotes, and backslash escapes.
 */
function extractLastUnquotedToken(seg: string): string {
  if (!seg || /[ \t]$/.test(seg)) return ''
  let tok = ''
  let inTok = false
  let q = ''
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i]
    if (q) {
      if (c === q) {
        q = ''
      } else if (q === '"' && c === '\\' && i + 1 < seg.length && '\\"$`'.includes(seg[i + 1])) {
        i++
        tok += seg[i]
      } else {
        tok += c
      }
      continue
    }
    if (c === ' ' || c === '\t') {
      if (inTok) {
        tok = ''
        inTok = false
      }
      continue
    }
    if (!inTok) {
      inTok = true
      tok = ''
    }
    if (c === "'" || c === '"') {
      q = c
    } else if (c === '\\') {
      if (i + 1 < seg.length) {
        i++
        tok += seg[i]
      }
    } else {
      tok += c
    }
  }
  return inTok ? tok : ''
}

/**
 * Extracts the active matched token prefix from the current input line for cyan
 * prefix highlighting in AutocompletePopup.
 */
export function getActiveTokenPrefix(line: string, source: string): string {
  const trimmed = line.trimStart()
  if (!trimmed) return ''
  const activeSeg = extractActiveShellSegment(trimmed).trimStart()
  if (!activeSeg) return ''
  if (source === 'history' || source === 'history_local') {
    const hasTrailingWs = /[ \t]$/.test(line)
    const norm = normalizeShellWhitespace(activeSeg)
    return hasTrailingWs && norm ? `${norm} ` : norm
  }
  let tok = extractLastUnquotedToken(activeSeg)
  if (!tok) return ''
  if (source === 'dir' || source === 'file') {
    const slash = tok.lastIndexOf('/')
    if (slash >= 0) tok = tok.slice(slash + 1)
  }
  return tok
}

/**
 * Computes the exact byte/character index in `command` matched by `queryPrefix`,
 * supporting case-insensitive matching, whitespace-normalized history queries
 * (e.g. `DOCKER   compose` matching `docker compose up`), and quoted/escaped paths.
 */
export function resolveHighlightMatchLength(
  command: string,
  source: string,
  inputLine?: string
): number {
  if (!command || !inputLine) return 0
  if (source === 'history' || source === 'history_local') {
    const trimmed = inputLine.trimStart()
    if (!trimmed) return 0
    const hasTrailingWs = /[ \t]$/.test(inputLine)
    const candidates = [trimmed]
    const seg = extractActiveShellSegment(trimmed).trimStart()
    if (seg && seg !== trimmed) candidates.push(seg)

    for (const cand of candidates) {
      const normCand = normalizeShellWhitespace(cand) + (hasTrailingWs ? ' ' : '')
      const len = matchNormalizedPrefixLength(command, normCand)
      if (len > 0) return len
    }
    return 0
  }

  const prefix = getActiveTokenPrefix(inputLine, source)
  if (!prefix) return 0
  if (command.toLowerCase().startsWith(prefix.toLowerCase())) {
    return Math.min(prefix.length, command.length)
  }
  return 0
}

function matchNormalizedPrefixLength(command: string, normPrefix: string): number {
  if (!normPrefix) return 0
  const loPrefix = normPrefix.toLowerCase()
  let ci = 0
  let pi = 0
  let q = ''
  let esc = false

  while (ci < command.length && (command[ci] === ' ' || command[ci] === '\t')) {
    ci++
  }

  while (pi < loPrefix.length) {
    if (ci >= command.length) return 0
    const pc = loPrefix[pi]
    const cc = command[ci]

    if (!q && !esc && pc === ' ' && (cc === ' ' || cc === '\t')) {
      while (ci < command.length && (command[ci] === ' ' || command[ci] === '\t')) {
        ci++
      }
      pi++
      continue
    }

    if (esc) {
      esc = false
    } else if (q) {
      if (q === '"' && cc === '\\') esc = true
      else if (cc === q) q = ''
    } else if (cc === '\\') {
      esc = true
    } else if (cc === "'" || cc === '"') {
      q = cc
    }

    if (cc.toLowerCase() !== pc) {
      return 0
    }
    ci++
    pi++
  }
  return ci
}

const BRACKETED_PASTE_MARKER_RE = /(?:\x1b\[|\x9b)20[01]~/g

function stripBracketedPasteMarkers(raw: string): string {
  let s = raw
  let prev: string
  do {
    prev = s
    s = s.replace(BRACKETED_PASTE_MARKER_RE, '')
  } while (s !== prev)
  return s
}

export interface InputLineState {
  text: string
  cursor: number
  dirty: boolean
}

export function createInputLineState(text = ''): InputLineState {
  const cps = [...text]
  return { text, cursor: cps.length, dirty: false }
}

/**
 * Returns the active autocomplete query string when the cursor is cleanly at end-of-line
 * and the buffer has not desynced (`!dirty`), or `""` when autocomplete must be suppressed.
 */
export function getActiveQueryFromState(state: InputLineState): string {
  if (state.dirty) return ''
  const cps = [...state.text]
  if (state.cursor !== cps.length) return ''
  return state.text
}

/**
 * Stateful Unicode code-point input line tracker supporting readline cursor movement,
 * editing keys, Ctrl+L preservation, and dirty-latching on history/Tab/path-Ctrl+W.
 */
export function applyInputToTracker(
  prev: InputLineState,
  rawData: string
): {
  state: InputLineState
  submittedCommand: string | null
  ctrlLPressed: boolean
  needsPromptResync: boolean
} {
  let data = rawData
  let isBracketedPaste = false
  if (data.startsWith('\x1b[200~') || data.startsWith('\x9b200~')) {
    isBracketedPaste = true
    data = stripBracketedPasteMarkers(data)
    if (
      data.includes('\x1b') ||
      data.includes('\x9b') ||
      data.includes('\r') ||
      data.includes('\n') ||
      /[\x00-\x1f\x7f-\x9f]/.test(data)
    ) {
      return {
        state: { text: '', cursor: 0, dirty: false },
        submittedCommand: null,
        ctrlLPressed: false,
        needsPromptResync: false,
      }
    }
  }

  let cps = [...prev.text]
  let cursor = Math.max(0, Math.min(prev.cursor, cps.length))
  let dirty = prev.dirty
  let submittedCommand: string | null = null
  let ctrlLPressed = false
  let needsPromptResync = false

  if (isBracketedPaste) {
    if (!dirty) {
      const ins = [...data]
      cps.splice(cursor, 0, ...ins)
      cursor += ins.length
    } else {
      needsPromptResync = true
    }
    return {
      state: { text: cps.join(''), cursor, dirty },
      submittedCommand: null,
      ctrlLPressed: false,
      needsPromptResync,
    }
  }

  let i = 0
  while (i < data.length) {
    const code = data.charCodeAt(i)

    // Escape sequences (7-bit ESC \x1b or 8-bit CSI \x9b)
    if (code === 0x1b || code === 0x9b) {
      const rest = data.slice(i)
      let consumed = 0
      let action:
        | 'left'
        | 'right'
        | 'home'
        | 'end'
        | 'delete'
        | 'history_or_mutating'
        | 'unknown' = 'unknown'

      if (rest.startsWith('\x1b[D') || rest.startsWith('\x1bOD')) {
        consumed = 3
        action = 'left'
      } else if (rest.startsWith('\x1b[C') || rest.startsWith('\x1bOC')) {
        consumed = 3
        action = 'right'
      } else if (rest.startsWith('\x1b[H') || rest.startsWith('\x1bOH')) {
        consumed = 3
        action = 'home'
      } else if (rest.startsWith('\x1b[1~') || rest.startsWith('\x1b[7~')) {
        consumed = 4
        action = 'home'
      } else if (rest.startsWith('\x1b[F') || rest.startsWith('\x1bOF')) {
        consumed = 3
        action = 'end'
      } else if (rest.startsWith('\x1b[4~') || rest.startsWith('\x1b[8~')) {
        consumed = 4
        action = 'end'
      } else if (rest.startsWith('\x1b[3~')) {
        consumed = 4
        action = 'delete'
      } else if (
        rest.startsWith('\x1b[A') ||
        rest.startsWith('\x1bOA') ||
        rest.startsWith('\x1b[B') ||
        rest.startsWith('\x1bOB')
      ) {
        consumed = 3
        action = 'history_or_mutating'
      } else if (rest.startsWith('\x1b.') || rest.startsWith('\x1b_')) {
        consumed = 2
        action = 'history_or_mutating'
      } else {
        // Parse generic CSI or ESC + key sequence
        const csiMatch = /^(?:\x1b\[|\x9b)[0-9;:?]*[ -/]*[@-~]/.exec(rest)
        if (csiMatch) {
          consumed = csiMatch[0].length
        } else if (rest.startsWith('\x1bO') && rest.length >= 3) {
          consumed = 3
        } else if (code === 0x1b && rest.length >= 2) {
          consumed = 2
        } else {
          consumed = 1
        }
        action = 'unknown'
      }

      if (action === 'left') {
        if (!dirty && cursor > 0) cursor--
      } else if (action === 'right') {
        if (!dirty && cursor < cps.length) cursor++
      } else if (action === 'home') {
        if (!dirty) cursor = 0
      } else if (action === 'end') {
        if (!dirty) cursor = cps.length
      } else if (action === 'delete') {
        if (!dirty && cursor < cps.length) {
          cps.splice(cursor, 1)
        }
      } else {
        // Up/Down, Alt+., Alt+B/F, Ctrl+Left/Right, plain Esc, etc.
        dirty = true
      }

      i += consumed
      continue
    }

    const cp = data.codePointAt(i)!
    const chLen = cp > 0xffff ? 2 : 1
    const ch = data.slice(i, i + chLen)
    i += chLen

    if (ch === '\r' || ch === '\n') {
      if (!dirty) {
        const trimmed = cps.join('').trim()
        if (trimmed) submittedCommand = trimmed
      }
      cps = []
      cursor = 0
      dirty = false
    } else if (cp === 0x03 || cp === 0x04) {
      // Ctrl+C / Ctrl+D cancels active line cleanly
      cps = []
      cursor = 0
      dirty = false
    } else if (cp === 0x0c) {
      // Ctrl+L: clear screen preserves readline buffer, cursor, and dirty flag!
      ctrlLPressed = true
    } else if (cp === 0x01) {
      // Ctrl+A: Home
      if (!dirty) cursor = 0
    } else if (cp === 0x05) {
      // Ctrl+E: End
      if (!dirty) cursor = cps.length
    } else if (cp === 0x02) {
      // Ctrl+B: Left
      if (!dirty && cursor > 0) cursor--
    } else if (cp === 0x06) {
      // Ctrl+F: Right (when passed through, e.g. on macOS)
      if (!dirty && cursor < cps.length) cursor++
    } else if (cp === 0x7f || cp === 0x08) {
      // Backspace
      if (!dirty && cursor > 0) {
        cps.splice(cursor - 1, 1)
        cursor--
      }
    } else if (cp === 0x0b) {
      // Ctrl+K: delete cursor..end
      if (!dirty) {
        cps.splice(cursor, cps.length - cursor)
      }
    } else if (cp === 0x15) {
      // Ctrl+U: delete 0..cursor
      if (!dirty) {
        cps.splice(0, cursor)
        cursor = 0
      }
    } else if (cp === 0x17) {
      // Ctrl+W: delete previous whitespace-delimited word; if token contains `/` (zsh vs bash wordchars differ), mark dirty!
      if (!dirty) {
        const before = cps.slice(0, cursor).join('')
        const m = /(\S+)(\s*)$/.exec(before)
        if (m) {
          if (m[1].includes('/')) {
            dirty = true
          } else {
            const delCount = [...m[0]].length
            cps.splice(cursor - delCount, delCount)
            cursor -= delCount
          }
        } else if (before.length > 0) {
          // Only whitespace before cursor
          cps.splice(0, cursor)
          cursor = 0
        }
      }
    } else if (cp === 0x09) {
      // Raw shell Tab mutates remote buffer via readline completion
      dirty = true
    } else if (cp < 0x20 || (cp >= 0x80 && cp <= 0x9f)) {
      // Other readline control characters (Ctrl+R, Ctrl+T, Ctrl+Y, Ctrl+P/N, etc.)
      dirty = true
    } else {
      // Printable character
      if (!dirty) {
        cps.splice(cursor, 0, ch)
        cursor++
      } else {
        needsPromptResync = true
      }
    }
  }

  return {
    state: { text: cps.join(''), cursor, dirty },
    submittedCommand,
    ctrlLPressed,
    needsPromptResync,
  }
}

/**
 * Backwards-compatible stateless wrapper returning the active autocomplete query string.
 */
export function applyTerminalInputToLine(currentLine: string, rawData: string): string {
  const next = applyInputToTracker(createInputLineState(currentLine), rawData).state
  return getActiveQueryFromState(next)
}

const SECRET_PROMPT_RE =
  /(?:\[sudo\]|password|passphrase|verification\s+code|one-time\s+code|otp|pin\s+code|enter\s+pin|密码|口令|验证码|动态码)\s*[:：>]\s*$|(?:\[sudo\][^\r\n]*[:：]\s*$)|(?:enter\s+passphrase\s+for\b.*[:：]\s*$)/i

const SHELL_PROMPT_MARKER_RE = /^(?:[^\s]*[@:~\]\)][^\s]*|(?:.*?\s))?[$#%❯➜]\s(.*)$/

export interface PromptInspectionResult {
  secret: boolean
  extractedCommand: string | null
}

/**
 * Inspects the active xterm buffer cursor line to:
 * 1) Detect interactive password/passphrase/OTP/sudo prompts (`secret: true`), suppressing autocomplete.
 * 2) Resync a dirty line tracker when the cursor sits cleanly at the end of a recognizable shell prompt line.
 */
export function inspectActiveTerminalPrompt(
  term: Pick<Terminal, 'buffer' | 'cols'> | null | undefined
): PromptInspectionResult {
  const buf = term?.buffer?.active
  if (!buf || typeof buf.getLine !== 'function') {
    return { secret: false, extractedCommand: null }
  }
  const absY = (buf.baseY || 0) + (buf.cursorY || 0)
  const line = buf.getLine(absY)
  if (!line || typeof line.translateToString !== 'function') {
    return { secret: false, extractedCommand: null }
  }
  const cursorX = Math.max(0, buf.cursorX || 0)
  // Do NOT pass trimRight=true for prefix up to cursorX, otherwise trailing spaces in
  // `root@vps:~# docker compose ` before cursorX would be stripped!
  const prefix = line.translateToString(false, 0, cursorX)
  const fullLine = line.translateToString(true)
  const afterCursor = line.translateToString(true, cursorX)

  // Check secret prompt against either text before cursor or full trimmed line (when password typing hasn't echoed)
  const probeSecret = prefix.trimEnd() || fullLine.trimEnd()
  if (probeSecret && SECRET_PROMPT_RE.test(`${probeSecret} `)) {
    return { secret: true, extractedCommand: null }
  }
  if (
    SECRET_PROMPT_RE.test(prefix) ||
    (afterCursor.trim() === '' && SECRET_PROMPT_RE.test(fullLine))
  ) {
    return { secret: true, extractedCommand: null }
  }

  // Only resync command text when all cells after cursorX on this row are blank (cursor is at end-of-line)
  if (afterCursor.trim() !== '') {
    return { secret: false, extractedCommand: null }
  }

  // Match clear shell prompt markers: either standalone/whitespace-preceded `[$#%❯➜] ` (starship/oh-my-zsh/zsh)
  // or traditional `user@host:cwd# ` / `[user@host cwd]$ ` / `(venv) host% ` prompt endings.
  const promptMatch = SHELL_PROMPT_MARKER_RE.exec(prefix)
  if (!promptMatch) {
    return { secret: false, extractedCommand: null }
  }
  return { secret: false, extractedCommand: promptMatch[1] }
}

/**
 * Checks whether a submitted shell command launches or attaches an interactive
 * `tmux` or `screen` terminal multiplexer (ignoring non-interactive listing/version subcommands).
 */
export function isMultiplexerLaunchCommand(rawCommand: string): boolean {
  const seg = extractActiveShellSegment(rawCommand).trim()
  if (!seg) return false
  const parts = seg.split(/\s+/).filter(Boolean)
  let idx = 0
  while (idx < parts.length) {
    const tok = parts[idx]
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++
      continue
    }
    const base = tok.split('/').pop()?.toLowerCase() ?? ''
    if (base === 'command' || base === 'env' || base === 'sudo') {
      idx++
      while (idx < parts.length && parts[idx].startsWith('-')) {
        idx++
      }
      continue
    }
    break
  }
  if (idx >= parts.length) return false
  const cmdBase = parts[idx].split('/').pop()?.toLowerCase() ?? ''
  const args = parts.slice(idx + 1)

  if (cmdBase === 'tmux') {
    for (const a of args) {
      if (a === '-V' || a === '-h' || a === '--help') return false
    }
    const sub = args.find((a) => !a.startsWith('-'))?.toLowerCase()
    const nonInteractiveTmux = new Set([
      'ls',
      'list-sessions',
      'list-windows',
      'list-panes',
      'list-clients',
      'list-commands',
      'list-keys',
      'has-session',
      'has',
      'kill-session',
      'kill-server',
      'kill-window',
      'kill-pane',
      'show-options',
      'show',
      'show-environment',
      'showenv',
      'display-message',
      'display',
      'info',
      'source-file',
      'source',
      'send-keys',
      'send',
      'capture-pane',
      'set-option',
      'set',
    ])
    if (sub && nonInteractiveTmux.has(sub)) return false
    // Detached creation `tmux new -d` does not enter alternate screen
    if ((sub === 'new' || sub === 'new-session') && args.includes('-d')) return false
    return true
  }

  if (cmdBase === 'screen') {
    for (const a of args) {
      if (
        a === '-ls' ||
        a === '-list' ||
        a === '-v' ||
        a === '-h' ||
        a === '-help' ||
        a === '--help' ||
        a === '-wipe' ||
        a === '-dmS' ||
        a === '-d' && args.includes('-m') ||
        /^-.*d.*m/.test(a) ||
        /^-.*m.*d/.test(a)
      ) {
        return false
      }
    }
    return true
  }

  return false
}

export function computeIsTuiSuppressed(
  bufferType: string | undefined,
  isMultiplexerAlt: boolean,
  appCursorKeys: boolean
): boolean {
  const isAlt = bufferType === 'alternate'
  return (isAlt && !isMultiplexerAlt) || (isAlt && isMultiplexerAlt && appCursorKeys)
}

export interface SessionTrackerHandle {
  getState: () => InputLineState
  setState: (next: InputLineState) => void
  getCommittedLine: () => string
  setCommittedLine: (nextText: string) => void
}

const sessionTrackers = new Map<string, SessionTrackerHandle>()

export function registerSessionTracker(
  sessionId: string,
  handle: SessionTrackerHandle | null
): () => void {
  if (!sessionId) return () => {}
  if (handle) {
    sessionTrackers.set(sessionId, handle)
  } else {
    sessionTrackers.delete(sessionId)
  }
  return () => {
    if (handle && sessionTrackers.get(sessionId) === handle) {
      sessionTrackers.delete(sessionId)
    }
  }
}

export function getRegisteredSessionTracker(sessionId: string): SessionTrackerHandle | undefined {
  return sessionTrackers.get(sessionId)
}

export function clearRegisteredSessionTrackers(): void {
  sessionTrackers.clear()
}

export interface BroadcastCompletionStep {
  sessionId: string
  prevLine: string
  payload: string
}

/**
 * Computes per-session completion wire deltas (`backspaces + insertText`) for Broadcast mode
 * against each session's own tracked input line so divergent shells never corrupt each other.
 */
export function buildBroadcastCompletionPlan(
  primarySessionId: string,
  primaryPrevLine: string,
  targetIds: string[],
  targetLine: string
): BroadcastCompletionStep[] {
  const uniqueIds = Array.from(new Set(targetIds))
  return uniqueIds.map((sid) => {
    let prevLine = ''
    if (sid === primarySessionId) {
      prevLine = primaryPrevLine
    } else {
      const reg = getRegisteredSessionTracker(sid)
      prevLine = reg ? reg.getCommittedLine() : ''
    }
    const { backspaces, insertText } = computeCompletionInsert(prevLine, targetLine)
    return {
      sessionId: sid,
      prevLine,
      payload: '\x7f'.repeat(backspaces) + insertText,
    }
  })
}

export function sanitizePasteText(raw: string): string {
  if (!raw) return ''
  return stripBracketedPasteMarkers(raw)
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
}

export function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let val = bytes / 1024
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(val >= 100 ? 0 : 1)} ${units[idx]}`
}
