import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('@xterm/xterm', () => ({ Terminal: vi.fn() }))
vi.mock('@xterm/addon-fit', () => ({ FitAddon: vi.fn() }))
vi.mock('@xterm/addon-web-links', () => ({ WebLinksAddon: vi.fn() }))
vi.mock('@xterm/addon-search', () => ({ SearchAddon: vi.fn() }))
vi.mock('@xterm/addon-unicode11', () => ({ Unicode11Addon: vi.fn() }))

import type { Terminal } from '@xterm/xterm'
import type { CompletionItem } from '../../types'
import {
  MAX_AUTOCOMPLETE_SUGGESTIONS,
  applyInputToTracker,
  applyTerminalInputToLine,
  buildBroadcastCompletionPlan,
  clearRegisteredSessionTrackers,
  computeCompletionInsert,
  computeGhostCompletionPreview,
  computeIsTuiSuppressed,
  createInputLineState,
  formatBytes,
  getActiveQueryFromState,
  getActiveTokenPrefix,
  getRegisteredSessionTracker,
  inspectActiveTerminalPrompt,
  isMultiplexerLaunchCommand,
  registerSessionTracker,
  resolveCompletionCategoryBadge,
  resolveHighlightMatchLength,
  sanitizePasteText,
} from './autocomplete'
import { AutocompletePopup } from './AutocompletePopup'
import { attachDecckmHandler } from './terminalHandlers'

function createPromptMockTerm(fullLineText: string, cursorX: number): Pick<Terminal, 'buffer' | 'cols'> {
  return {
    cols: 120,
    buffer: {
      active: {
        baseY: 0,
        cursorY: 0,
        cursorX,
        getLine: () => ({
          translateToString: (trimRight?: boolean, startCol = 0, endCol?: number) => {
            const slice =
              endCol !== undefined
                ? fullLineText.slice(startCol, endCol)
                : fullLineText.slice(startCol)
            return trimRight ? slice.replace(/\s+$/, '') : slice
          },
        }),
      },
    },
  } as unknown as Pick<Terminal, 'buffer' | 'cols'>
}

describe('autocomplete helpers & stateful smart autocomplete', () => {
  afterEach(() => {
    clearRegisteredSessionTrackers()
  })

  it('computes clean suffix insertion for prefix matches', () => {
    expect(computeCompletionInsert('apt ', 'apt update')).toEqual({
      backspaces: 0,
      insertText: 'update',
    })
    expect(computeCompletionInsert('dock', 'docker ps -a')).toEqual({
      backspaces: 0,
      insertText: 'er ps -a',
    })
    expect(computeCompletionInsert('apk a', 'apk add --no-cache ')).toEqual({
      backspaces: 0,
      insertText: 'dd --no-cache ',
    })
  })

  it('completes directory and file paths on command tail without duplicating prefixes', () => {
    expect(computeCompletionInsert('cd doc', 'cd docker-compose/')).toEqual({
      backspaces: 0,
      insertText: 'ker-compose/',
    })
    expect(computeCompletionInsert('nano /etc/ng', 'nano /etc/nginx/')).toEqual({
      backspaces: 0,
      insertText: 'inx/',
    })
    expect(computeCompletionInsert('cd ', 'cd logs/')).toEqual({
      backspaces: 0,
      insertText: 'logs/',
    })
    expect(computeCompletionInsert('cd DOC', 'cd docker-compose/')).toEqual({
      backspaces: 3,
      insertText: 'docker-compose/',
    })
    expect(computeCompletionInsert('nano /etc/conf', 'nano /etc/nginx.conf')).toEqual({
      backspaces: 4,
      insertText: 'nginx.conf',
    })
  })

  it('uses Unicode code-point case-sensitive LCP for CJK, emoji, and chained commands', () => {
    expect(computeCompletionInsert('cd 项目', 'cd 项目文档/')).toEqual({
      backspaces: 0,
      insertText: '文档/',
    })
    expect(computeCompletionInsert('cd 项目A', 'cd 项目文档/')).toEqual({
      backspaces: 1,
      insertText: '文档/',
    })
    expect(computeCompletionInsert('cd 🚀a', 'cd 🚀b')).toEqual({
      backspaces: 1,
      insertText: 'b',
    })
    expect(computeCompletionInsert('cd 🚀', 'cd 📦')).toEqual({
      backspaces: 1,
      insertText: '📦',
    })
    expect(computeCompletionInsert('cd /opt && Docker c', 'cd /opt && docker compose ')).toEqual({
      backspaces: 8,
      insertText: 'docker compose ',
    })
  })

  it('replaces typed token when selecting a substring match', () => {
    expect(computeCompletionInsert('compose', 'docker compose up -d')).toEqual({
      backspaces: 7,
      insertText: 'docker compose up -d',
    })
  })

  it('preserves readline input state unchanged on Ctrl+L (\\x0c)', () => {
    let st = createInputLineState('docker compose ')
    const r = applyInputToTracker(st, '\x0c')
    expect(r.ctrlLPressed).toBe(true)
    expect(r.state).toEqual({ text: 'docker compose ', cursor: 15, dirty: false })
    expect(getActiveQueryFromState(r.state)).toBe('docker compose ')

    // Even when cursor is mid-line, Ctrl+L preserves exact text & cursor position
    st = applyInputToTracker(r.state, '\x1b[D\x1b[D').state
    const r2 = applyInputToTracker(st, '\x0c')
    expect(r2.state).toEqual({ text: 'docker compose ', cursor: 13, dirty: false })
  })

  it('tracks Left/Right/Home/End/Delete/Backspace/Ctrl+K/Ctrl+U without wiping buffer and resumes completion at EOL', () => {
    let st = createInputLineState('docker cmopose')
    // Move left 6 code points ('mopose') -> cursor at index 8
    st = applyInputToTracker(st, '\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D').state
    expect(st).toEqual({ text: 'docker cmopose', cursor: 8, dirty: false })
    // Mid-line cursor suppresses active query without wiping text!
    expect(getActiveQueryFromState(st)).toBe('')

    // Delete 'm', move right past 'o', insert 'm' -> 'docker compose'
    st = applyInputToTracker(st, '\x1b[3~').state // 'docker copose'
    expect(st.text).toBe('docker copose')
    st = applyInputToTracker(st, '\x1b[C').state // cursor after 'o'
    st = applyInputToTracker(st, 'm').state // 'docker compose'
    expect(st).toEqual({ text: 'docker compose', cursor: 10, dirty: false })
    expect(getActiveQueryFromState(st)).toBe('')

    // Move back to End (\x1b[F or ^E \x05) -> immediately resumes exact completion!
    st = applyInputToTracker(st, '\x05').state
    expect(st).toEqual({ text: 'docker compose', cursor: 14, dirty: false })
    expect(getActiveQueryFromState(st)).toBe('docker compose')

    // Home (\x1b[H) + prepend 'sudo ' + End (\x1b[4~)
    st = applyInputToTracker(st, '\x1b[H').state
    expect(st.cursor).toBe(0)
    expect(getActiveQueryFromState(st)).toBe('')
    st = applyInputToTracker(st, 'sudo ').state
    st = applyInputToTracker(st, '\x1b[4~').state
    expect(getActiveQueryFromState(st)).toBe('sudo docker compose')

    // Ctrl+K (\x0b) deletes cursor..end; Ctrl+U (\x15) deletes 0..cursor
    st = applyInputToTracker(st, '\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D').state // before 'compose'
    st = applyInputToTracker(st, '\x0b').state
    expect(st).toEqual({ text: 'sudo docker ', cursor: 12, dirty: false })
    expect(getActiveQueryFromState(st)).toBe('sudo docker ')

    st = applyInputToTracker(createInputLineState('echo secret'), '\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x15').state
    expect(st).toEqual({ text: 'secret', cursor: 0, dirty: false })

    // Emoji code-point safety with Left/Right/Backspace
    let em = createInputLineState('cd 🚀📦')
    expect(em.cursor).toBe(5)
    em = applyInputToTracker(em, '\x1b[D').state
    expect(em.cursor).toBe(4)
    em = applyInputToTracker(em, '\x7f').state
    expect(em).toEqual({ text: 'cd 📦', cursor: 3, dirty: false })
    em = applyInputToTracker(em, '\x1bOC').state
    expect(getActiveQueryFromState(em)).toBe('cd 📦')
  })

  it('latches dirty=true on Up/Down history, Alt+., raw Tab, and path Ctrl+W, and resyncs cleanly via live xterm prompt extraction', () => {
    let st = createInputLineState('ls')
    // Press Up arrow (\x1b[A) -> dirty=true
    const upRes = applyInputToTracker(st, '\x1b[A')
    st = upRes.state
    expect(st.dirty).toBe(true)
    expect(getActiveQueryFromState(st)).toBe('')

    // Typing 'u' while dirty sets needsPromptResync=true and NEVER pretends 'u' is at column 0!
    const typedWhileDirty = applyInputToTracker(st, 'u')
    expect(typedWhileDirty.needsPromptResync).toBe(true)
    expect(typedWhileDirty.state.dirty).toBe(true)
    expect(getActiveQueryFromState(typedWhileDirty.state)).toBe('')

    // Live xterm buffer shows recalled command `root@vps:~# docker compose ` with cursor at EOL (col 27)
    const promptLine = 'root@vps:~# docker compose    '
    const termAtEol = createPromptMockTerm(promptLine, 'root@vps:~# docker compose '.length)
    const inspected = inspectActiveTerminalPrompt(termAtEol)
    expect(inspected).toEqual({ secret: false, extractedCommand: 'docker compose ' })

    // Combining extracted prompt command + typed 'u' resyncs to 'docker compose u'!
    const resynced = createInputLineState(inspected.extractedCommand! + 'u')
    expect(resynced).toEqual({ text: 'docker compose u', cursor: 16, dirty: false })
    expect(getActiveQueryFromState(resynced)).toBe('docker compose u')

    // If cursor is mid-line (non-blank characters after cursorX), prompt extraction refuses resync so dirty stays latched!
    const midLineTerm = createPromptMockTerm('root@vps:~# docker compose up -d', 'root@vps:~# docker compose '.length)
    expect(inspectActiveTerminalPrompt(midLineTerm)).toEqual({ secret: false, extractedCommand: null })

    // If line has no recognizable prompt marker, dirty stays latched until Enter / Ctrl+C / Ctrl+D
    const unpromptedTerm = createPromptMockTerm('docker compose ', 15)
    expect(inspectActiveTerminalPrompt(unpromptedTerm)).toEqual({ secret: false, extractedCommand: null })
    const afterEnter = applyInputToTracker(typedWhileDirty.state, '\r').state
    expect(afterEnter).toEqual({ text: '', cursor: 0, dirty: false })

    // Ctrl+W on plain word updates cleanly, while Ctrl+W across '/' marks dirty=true
    const plainW = applyInputToTracker(createInputLineState('docker compose'), '\x17').state
    expect(plainW).toEqual({ text: 'docker ', cursor: 7, dirty: false })
    const pathW = applyInputToTracker(createInputLineState('cd /var/log/nginx'), '\x17').state
    expect(pathW.dirty).toBe(true)
    expect(getActiveQueryFromState(pathW)).toBe('')
  })

  it('detects [sudo] password / passphrase / OTP prompts and suppresses autocomplete completely', () => {
    const prompts = [
      '[sudo] password for ubuntu: ',
      '[sudo] root 的密码：',
      "Enter passphrase for key '/root/.ssh/id_ed25519': ",
      'Password: ',
      'Verification code: ',
      '请输入口令: ',
      '验证码：',
    ]
    for (const p of prompts) {
      const mockTerm = createPromptMockTerm(p, p.length)
      const res = inspectActiveTerminalPrompt(mockTerm)
      expect(res.secret).toBe(true)
      expect(res.extractedCommand).toBeNull()
    }
  })

  it('distinguishes tmux / screen multiplexer alternate buffer from inner full-screen TUI via DECCKM (?1h / ?1l)', () => {
    expect(isMultiplexerLaunchCommand('tmux')).toBe(true)
    expect(isMultiplexerLaunchCommand('tmux a -t prod')).toBe(true)
    expect(isMultiplexerLaunchCommand('sudo tmux new -s main')).toBe(true)
    expect(isMultiplexerLaunchCommand('screen -R work')).toBe(true)
    expect(isMultiplexerLaunchCommand('tmux ls')).toBe(false)
    expect(isMultiplexerLaunchCommand('tmux -V')).toBe(false)
    expect(isMultiplexerLaunchCommand('tmux new -d -s bg')).toBe(false)
    expect(isMultiplexerLaunchCommand('screen -ls')).toBe(false)
    expect(isMultiplexerLaunchCommand('vim /etc/nginx/nginx.conf')).toBe(false)
    expect(isMultiplexerLaunchCommand('htop')).toBe(false)

    // Normal buffer -> NOT suppressed
    expect(computeIsTuiSuppressed('normal', false, false)).toBe(false)
    // Direct vim/htop in normal shell (alt screen, !isMultiplexerAlt) -> SUPPRESSED
    expect(computeIsTuiSuppressed('alternate', false, false)).toBe(true)
    // Inside tmux shell prompt (alt screen, isMultiplexerAlt=true, appCursorKeys=false) -> NOT suppressed!
    expect(computeIsTuiSuppressed('alternate', true, false)).toBe(false)
    // Inside vim/less/htop running inside tmux (alt screen, isMultiplexerAlt=true, DECCKM ?1h appCursorKeys=true) -> SUPPRESSED!
    expect(computeIsTuiSuppressed('alternate', true, true)).toBe(true)

    // Verify CSI handler wiring for \x1b[?1h and \x1b[?1l
    const csiHandlers = new Map<string, (params: unknown) => boolean>()
    const disposeH = vi.fn()
    const disposeL = vi.fn()
    const mockTerm = {
      parser: {
        registerCsiHandler: vi.fn((id: { prefix?: string; final: string }, cb: (params: unknown) => boolean) => {
          csiHandlers.set(`${id.prefix || ''}${id.final}`, cb)
          return { dispose: id.final === 'h' ? disposeH : disposeL }
        }),
      },
    } as unknown as Pick<Terminal, 'parser'>

    const states: boolean[] = []
    const sub = attachDecckmHandler(mockTerm, (enabled) => states.push(enabled))
    // Non-DECCKM private mode (e.g. ?2004h bracketed paste) does NOT toggle appCursorKeys
    csiHandlers.get('?h')!([2004])
    expect(states).toEqual([])
    // DECCKM ?1h enters TUI cursor mode
    csiHandlers.get('?h')!([1])
    expect(states).toEqual([true])
    // Multi-param CSI ?1;1000h also matches param 1
    csiHandlers.get('?l')!({ toArray: () => [1000, 1] })
    expect(states).toEqual([true, false])
    sub.dispose()
    expect(disposeH).toHaveBeenCalledTimes(1)
    expect(disposeL).toHaveBeenCalledTimes(1)
  })

  it('computes per-session broadcast completion deltas cleanly across divergent session buffers', () => {
    let line1 = 'doc'
    let line2 = ''
    let line3 = 'docker '
    const u1 = registerSessionTracker('s1', {
      getState: () => createInputLineState(line1),
      setState: (st) => {
        line1 = st.text
      },
      getCommittedLine: () => line1,
      setCommittedLine: (next) => {
        line1 = next
      },
    })
    const u2 = registerSessionTracker('s2', {
      getState: () => createInputLineState(line2),
      setState: (st) => {
        line2 = st.text
      },
      getCommittedLine: () => line2,
      setCommittedLine: (next) => {
        line2 = next
      },
    })
    const u3 = registerSessionTracker('s3', {
      getState: () => createInputLineState(line3),
      setState: (st) => {
        line3 = st.text
      },
      getCommittedLine: () => line3,
      setCommittedLine: (next) => {
        line3 = next
      },
    })

    const plan = buildBroadcastCompletionPlan('s1', 'doc', ['s1', 's2', 's3'], 'docker ps -a')
    expect(plan).toEqual([
      { sessionId: 's1', prevLine: 'doc', payload: 'ker ps -a' },
      { sessionId: 's2', prevLine: '', payload: 'docker ps -a' },
      { sessionId: 's3', prevLine: 'docker ', payload: 'ps -a' },
    ])

    for (const step of plan) {
      getRegisteredSessionTracker(step.sessionId)?.setCommittedLine('docker ps -a')
    }
    expect(line1).toBe('docker ps -a')
    expect(line2).toBe('docker ps -a')
    expect(line3).toBe('docker ps -a')

    u1()
    u2()
    u3()
  })

  it('unwraps bracketed paste sequences so single-line pastes stay in sync and multi-line pastes reset cleanly', () => {
    expect(applyTerminalInputToLine('cd ', '\x1b[200~/var/log/ng\x1b[201~')).toBe('cd /var/log/ng')
    expect(applyTerminalInputToLine('', '\x1b[200~docker compose \x1b[201~')).toBe('docker compose ')
    expect(applyTerminalInputToLine('cd ', '\x1b[200~项目文档\x1b[201~')).toBe('cd 项目文档')
    expect(applyTerminalInputToLine('cd ', '\x1b[200~\x1b[201~')).toBe('cd ')
    expect(applyTerminalInputToLine('cd ', '\x1b[200~line1\nline2\x1b[201~')).toBe('')
    expect(applyTerminalInputToLine('cd ', '\x1b[200~ls -la\r\x1b[201~')).toBe('')
    expect(applyTerminalInputToLine('cd ', '\x1b[200~foo\x1b[Dbar\x1b[201~')).toBe('')
  })

  it('extracts active token prefix and highlights whitespace-normalized history & quoted paths accurately', () => {
    expect(getActiveTokenPrefix('cd /opt/ng', 'dir')).toBe('ng')
    expect(getActiveTokenPrefix('cd /opt/', 'dir')).toBe('')
    expect(getActiveTokenPrefix('nano /etc/nginx.c', 'file')).toBe('nginx.c')
    expect(getActiveTokenPrefix('nano doc', 'file')).toBe('doc')
    expect(getActiveTokenPrefix('docker c', 'subcmd')).toBe('c')
    expect(getActiveTokenPrefix('docker ', 'subcmd')).toBe('')
    expect(getActiveTokenPrefix('ls -l', 'flag')).toBe('-l')
    expect(getActiveTokenPrefix('cd /opt && dock', 'builtin')).toBe('dock')
    expect(getActiveTokenPrefix('docker co', 'history_local')).toBe('docker co')
    expect(getActiveTokenPrefix('cd /opt && docker co', 'history')).toBe('docker co')
    expect(getActiveTokenPrefix('   ', 'dir')).toBe('')

    // Quoted paths with spaces
    expect(getActiveTokenPrefix('cd "/var/log/my a', 'dir')).toBe('my a')
    expect(getActiveTokenPrefix("cat '/opt/app dir/con", 'file')).toBe('con')
    expect(resolveHighlightMatchLength('my app/', 'dir', 'cd "/var/log/my a')).toBe(4)
    expect(resolveHighlightMatchLength('config.yaml', 'file', "cat '/opt/app dir/con")).toBe(3)

    // Whitespace-normalized history matches (e.g. `DOCKER   compose` matching `docker compose up -d`)
    const cmd = 'docker compose up -d'
    const matchLen = resolveHighlightMatchLength(cmd, 'history_local', 'DOCKER   compose')
    expect(cmd.slice(0, matchLen)).toBe('docker compose')

    const chainedLen = resolveHighlightMatchLength(cmd, 'history', 'cd /srv &&   DOCKER   compose ')
    expect(cmd.slice(0, chainedLen)).toBe('docker compose ')
  })

  it('formats byte sizes cleanly', () => {
    expect(formatBytes(512)).toBe('512 B')
    expect(formatBytes(2048)).toBe('2.0 KB')
    expect(formatBytes(1024 * 1024 * 3.5)).toBe('3.5 MB')
  })

  it('normalizes CRLF/CR and loop-strips nested 7-bit and C1 bracketed paste escapes', () => {
    expect(sanitizePasteText('line1\r\nline2\r\n  indented\rline3')).toBe('line1\nline2\n  indented\nline3')
    expect(sanitizePasteText('a\x1b[201~b\x1b[200~c')).toBe('abc')
    expect(sanitizePasteText('safe\x1b[20\x1b[201~1~\nevil\n')).toBe('safe\nevil\n')
    expect(sanitizePasteText('safe\x1b\x1b[200~[201~evil')).toBe('safeevil')
    expect(sanitizePasteText('safe\x9b201~evil\x9b200~')).toBe('safeevil')
    expect(sanitizePasteText('safe\x9b20\x9b201~1~evil')).toBe('safeevil')
    expect(sanitizePasteText('x\x1b[20\x1b[20\x1b[201~1~1~y')).toBe('xy')

    const indentedCode = '    def handler():\r\n        if ready:\r\n\t\treturn 42\r    handler()'
    const sanitized = sanitizePasteText(indentedCode)
    expect(sanitized).toBe('    def handler():\n        if ready:\n\t\treturn 42\n    handler()')
    const framedForPty = `\x1b[200~${sanitized.replace(/\r?\n/g, '\r')}\x1b[201~`
    expect(framedForPty).toBe('\x1b[200~    def handler():\r        if ready:\r\t\treturn 42\r    handler()\x1b[201~')
    expect(framedForPty.includes('\n')).toBe(false)
  })

  it('supports up to 8 diversity-ranked autocomplete items with concise category badges and inline ghost preview', () => {
    expect(MAX_AUTOCOMPLETE_SUGGESTIONS).toBe(8)

    const items: CompletionItem[] = [
      { command: 'logs/', description: '', category: '目录', source: 'dir', insertText: 'cd logs/', score: 920 },
      { command: 'docker-compose.yml', description: '', category: '文件', source: 'file', insertText: 'cat docker-compose.yml', score: 910 },
      { command: 'nginx-proxy', description: '运行中', category: '容器', source: 'subcmd', insertText: 'docker logs nginx-proxy', score: 900 },
      { command: 'nginx:alpine', description: '本地镜像', category: '镜像', source: 'subcmd', insertText: 'docker run nginx:alpine ', score: 880 },
      { command: 'nginx', description: '系统服务', category: '服务', source: 'subcmd', insertText: 'systemctl restart nginx', score: 870 },
      { command: 'web', description: '编排服务', category: 'Compose', source: 'subcmd', insertText: 'docker compose restart web', score: 860 },
      { command: 'main', description: 'Git分支', category: '分支', source: 'subcmd', insertText: 'git checkout main', score: 850 },
      { command: 'dcleanup --all', description: '清理', category: '快捷', source: 'shortcut', insertText: 'dcleanup --all', score: 690 },
      { command: 'extra-9th-item', description: '', category: '历史', source: 'history', insertText: 'extra-9th-item', score: 400 },
    ]

    expect(resolveCompletionCategoryBadge(items[0])).toBe('目录')
    expect(resolveCompletionCategoryBadge(items[1])).toBe('文件')
    expect(resolveCompletionCategoryBadge(items[2])).toBe('容器')
    expect(resolveCompletionCategoryBadge(items[3])).toBe('镜像')
    expect(resolveCompletionCategoryBadge(items[4])).toBe('服务')
    expect(resolveCompletionCategoryBadge(items[5])).toBe('编排')
    expect(resolveCompletionCategoryBadge(items[6])).toBe('分支')
    expect(resolveCompletionCategoryBadge(items[7])).toBe('快捷')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: '地区' })).toBe('区域')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: '端口' })).toBe('端口')
    expect(resolveCompletionCategoryBadge({ source: 'subcmd', category: 'tmux会话' })).toBe('会话')
    expect(resolveCompletionCategoryBadge({ source: 'flag', category: '参数' })).toBe('参数')
    expect(resolveCompletionCategoryBadge({ source: 'builtin', category: '远端命令' })).toBe('远端命令')
    expect(resolveCompletionCategoryBadge({ source: 'history_local', category: '' })).toBe('本机历史')
    expect(resolveCompletionCategoryBadge({ source: 'history', category: '' })).toBe('历史')

    // Ghost preview computation
    expect(computeGhostCompletionPreview('cd lo', items[0])).toEqual({
      typed: 'cd lo',
      ghost: 'gs/',
      replacesToken: false,
    })
    expect(
      computeGhostCompletionPreview('dcu', {
        command: 'docker compose up -d',
        insertText: 'docker compose up -d',
      })
    ).toEqual({
      typed: 'dcu',
      ghost: ' → docker compose up -d',
      replacesToken: true,
    })

    // Render AutocompletePopup with 9 items -> capped to 8 items + ghost preview rendered
    const html = renderToStaticMarkup(
      React.createElement(AutocompletePopup, {
        suggestions: items,
        selectedIdx: 0,
        inputLine: 'cd lo',
        onSelectIndex: () => {},
        onApply: () => {},
      })
    )
    expect(html).toContain('autocomplete-ghost-preview')
    expect(html).toContain('gs/')
    expect(html).toContain('dcleanup --all')
    expect(html).not.toContain('extra-9th-item')
  })
})
