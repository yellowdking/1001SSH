import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { ServerView, SessionInfo, SFTPFileEntry } from '../../types'
import { createSftpActions, parseModeStringToOctal } from './sftpActions'
import { buildPeerTransferRequest, filterPeerTargetServers } from './SftpPeerTransferModal'
import {
  buildPasteTransferRequest,
  checkPasteSelfConflict,
  clearSftpClipboard,
  clearSftpClipboardIfMatches,
  findPasteNameConflicts,
  getSftpClipboard,
  setSftpClipboard,
} from './sftpClipboard'

function makeEntry(path: string, name: string, isDir = false): SFTPFileEntry {
  return {
    name,
    path,
    isDir,
    isSymlink: false,
    size: 128,
    mode: isDir ? 'drwxr-xr-x' : '-rw-r--r--',
    modTime: '2026-01-01T00:00:00Z',
  }
}

describe('sftpActions', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  afterEach(() => {
    delete (globalThis as unknown as { window?: unknown }).window
  })

  it('uses scheduleUploadRefresh instead of immediate duplicate loadDir after upload dialog', async () => {
    const SFTPUploadDialog = vi.fn().mockResolvedValue(3)
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPUploadDialog } } },
    }

    const loadDir = vi.fn().mockResolvedValue(undefined)
    const scheduleUploadRefresh = vi.fn()
    const onToast = vi.fn()
    let currentPath = '/var/www'

    const actions = createSftpActions({
      sessionId: 'sess-upload',
      getCurrentPath: () => currentPath,
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir,
      scheduleUploadRefresh,
      confirm: vi.fn().mockResolvedValue(true),
      prompt: vi.fn().mockResolvedValue(null),
      onToast,
    })

    await actions.handleUpload()
    expect(SFTPUploadDialog).toHaveBeenCalledWith('sess-upload', '/var/www')
    expect(scheduleUploadRefresh).toHaveBeenCalledWith('/var/www')
    expect(loadDir).not.toHaveBeenCalled()
    expect(onToast).toHaveBeenCalledWith('已成功上传 3 个文件')
  })

  it('rejects traversal names (., .., /, \\0) in mkdir and rename, and captures base dir before prompt', async () => {
    const SFTPMkdir = vi.fn().mockResolvedValue(undefined)
    const SFTPRename = vi.fn().mockResolvedValue(undefined)
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPMkdir, SFTPRename } } },
    }

    let currentPath = '/srv/app'
    let resolvePrompt!: (v: string | null) => void
    const prompt = vi
      .fn()
      .mockImplementationOnce(
        () =>
          new Promise<string | null>((r) => {
            resolvePrompt = r
          })
      )
      .mockResolvedValueOnce('..')
      .mockResolvedValueOnce('bad/name')

    const loadDir = vi.fn().mockResolvedValue(undefined)
    const onToast = vi.fn()
    const actions = createSftpActions({
      sessionId: 'sess-path',
      getCurrentPath: () => currentPath,
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir,
      confirm: vi.fn().mockResolvedValue(true),
      prompt,
      onToast,
    })

    // CWD changes while mkdir prompt is open -> must still create under original '/srv/app' and NOT reload '/tmp'
    const mkdirPromise = actions.handleMkdir()
    currentPath = '/tmp'
    resolvePrompt('logs')
    await mkdirPromise
    expect(SFTPMkdir).toHaveBeenCalledWith('sess-path', '/srv/app/logs')
    expect(loadDir).not.toHaveBeenCalled()

    // Rename rejecting '..' and '/'
    const file = makeEntry('/srv/app/config.yaml', 'config.yaml')
    await actions.handleRename(file)
    await actions.handleRename(file)
    expect(SFTPRename).not.toHaveBeenCalled()
    expect(onToast).toHaveBeenCalledWith(expect.stringContaining('"." 或 ".."'), 'error')
    expect(onToast).toHaveBeenCalledWith(expect.stringContaining('"/"'), 'error')
  })

  it('derives compress target directory from entry.path regardless of CWD drift', async () => {
    const SFTPCompress = vi.fn().mockResolvedValue('/data/dir.tar.gz')
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPCompress } } },
    }

    let currentPath = '/other/dir'
    const loadDir = vi.fn().mockResolvedValue(undefined)
    const actions = createSftpActions({
      sessionId: 'sess-comp',
      getCurrentPath: () => currentPath,
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir,
      confirm: vi.fn().mockResolvedValue(true),
      prompt: vi.fn().mockResolvedValue('tar.gz'),
      onToast: vi.fn(),
    })

    await actions.handleCompress(makeEntry('/data/dir', 'dir', true))
    expect(SFTPCompress).toHaveBeenCalledWith('sess-comp', '/data', ['dir'], 'tar.gz')
    expect(loadDir).not.toHaveBeenCalled()
  })

  it('shows info toast instead of error toast when SFTP transfer is cancelled, and wires cancelSftpTransfer RPC', async () => {
    const SFTPUploadDialog = vi.fn().mockRejectedValue(new Error('传输已取消'))
    const SFTPDownloadDialog = vi.fn().mockRejectedValue(new Error('传输已取消'))
    const SFTPDownloadFolderDialog = vi.fn().mockRejectedValue(new Error('传输已取消'))
    const CancelSFTPTransfer = vi.fn().mockResolvedValue(undefined)
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPUploadDialog, SFTPDownloadDialog, SFTPDownloadFolderDialog, CancelSFTPTransfer } } },
    }

    const { sftpApi } = await import('../../wailsSftpApi')
    await sftpApi.cancelSftpTransfer('xfer-99')
    expect(CancelSFTPTransfer).toHaveBeenCalledWith('xfer-99')

    const onToast = vi.fn()
    const actions = createSftpActions({
      sessionId: 'sess-cancel',
      getCurrentPath: () => '/var/www',
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir: vi.fn().mockResolvedValue(undefined),
      confirm: vi.fn().mockResolvedValue(true),
      prompt: vi.fn().mockResolvedValue(null),
      onToast,
    })

    await actions.handleUpload()
    await actions.handleDownload(makeEntry('/var/www/a.bin', 'a.bin'))
    await actions.handleDownloadFolder(makeEntry('/var/www/dir', 'dir', true))
    expect(onToast).toHaveBeenNthCalledWith(1, '已取消传输')
    expect(onToast).toHaveBeenNthCalledWith(2, '已取消传输')
    expect(onToast).toHaveBeenNthCalledWith(3, '已取消传输')
  })

  it('deduplicates concurrent upload and download native file dialogs per session', async () => {
    let resolveUpload!: (n: number) => void
    let resolveDownload!: (p: string) => void
    const SFTPUploadDialog = vi.fn(
      () => new Promise<number>((r) => { resolveUpload = r })
    )
    const SFTPDownloadDialog = vi.fn(
      () => new Promise<string>((r) => { resolveDownload = r })
    )
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPUploadDialog, SFTPDownloadDialog } } },
    }

    const actions = createSftpActions({
      sessionId: 'sess-dedup',
      getCurrentPath: () => '/srv/data',
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir: vi.fn().mockResolvedValue(undefined),
      confirm: vi.fn().mockResolvedValue(true),
      prompt: vi.fn().mockResolvedValue(null),
      onToast: vi.fn(),
    })

    const up1 = actions.handleUpload()
    const up2 = actions.handleUpload()
    expect(SFTPUploadDialog).toHaveBeenCalledTimes(1)
    resolveUpload(0)
    await Promise.all([up1, up2])

    const entry = makeEntry('/srv/data/archive.tar.gz', 'archive.tar.gz')
    const dl1 = actions.handleDownload(entry)
    const dl2 = actions.handleDownload(entry)
    expect(SFTPDownloadDialog).toHaveBeenCalledTimes(1)
    resolveDownload('')
    await Promise.all([dl1, dl2])
  })

  it('builds cross-server peer SFTP transfer requests and reuses connected destination sessions', async () => {
    const SFTPTransferToServer = vi.fn().mockResolvedValue({
      filesTransferred: 2,
      bytesTransferred: 4096,
      dstDir: '/tmp',
    })
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPTransferToServer } } },
    }

    const servers = [
      { id: 'srv-1', name: 'A' },
      { id: 'srv-2', name: 'B' },
    ] as ServerView[]
    expect(filterPeerTargetServers(servers, 'srv-1').map((s) => s.id)).toEqual(['srv-2'])

    const sessions = [
      { sessionId: 'sess-1', serverId: 'srv-1', status: 'connected', sftpReady: true },
      { sessionId: 'sess-2', serverId: 'srv-2', status: 'connected', sftpReady: true },
    ] as SessionInfo[]

    const req = buildPeerTransferRequest('sess-1', ['/data/app.tar.gz'], 'srv-2', '  ', sessions)
    expect(req).toEqual({
      srcSessionId: 'sess-1',
      srcPaths: ['/data/app.tar.gz'],
      dstServerId: 'srv-2',
      dstSessionId: 'sess-2',
      dstDir: '/tmp',
    })

    const { sftpApi } = await import('../../wailsSftpApi')
    const res = await sftpApi.sftpTransferToServer(req)
    expect(SFTPTransferToServer).toHaveBeenCalledWith(req)
    expect(res.filesTransferred).toBe(2)
  })

  it('manages sftp clipboard store, builds copy/cut paste requests, and detects self & name conflicts', () => {
    clearSftpClipboard()
    expect(getSftpClipboard()).toBeNull()

    const clipCopy = {
      mode: 'copy' as const,
      srcSessionId: 'sess-1',
      srcServerId: 'srv-1',
      srcServerName: 'VPS-1',
      items: [
        { name: 'app', path: '/srv/app', isDir: true },
        { name: '.env', path: '/srv/.env', isDir: false },
      ],
    }
    setSftpClipboard(clipCopy)
    expect(getSftpClipboard()).toBe(clipCopy)

    const clipCut = { ...clipCopy, mode: 'cut' as const }
    // Matching guard must not clear a newer clipboard snapshot
    setSftpClipboard(clipCut)
    clearSftpClipboardIfMatches(clipCopy)
    expect(getSftpClipboard()).toBe(clipCut)

    const sameSess = { sessionId: 'sess-1', serverId: 'srv-1' } as SessionInfo
    const otherSess = { sessionId: 'sess-2', serverId: 'srv-2' } as SessionInfo

    expect(buildPasteTransferRequest(clipCopy, otherSess, '/opt/data')).toEqual({
      srcSessionId: 'sess-1',
      srcServerId: 'srv-1',
      srcPaths: ['/srv/app', '/srv/.env'],
      dstSessionId: 'sess-2',
      dstServerId: 'srv-2',
      dstDir: '/opt/data',
      deleteSource: undefined,
    })

    expect(buildPasteTransferRequest(clipCut, otherSess, '/opt/data/')).toEqual({
      srcSessionId: 'sess-1',
      srcServerId: 'srv-1',
      srcPaths: ['/srv/app', '/srv/.env'],
      dstSessionId: 'sess-2',
      dstServerId: 'srv-2',
      dstDir: '/opt/data',
      deleteSource: true,
    })

    // Same-VPS self and descendant paste blocked; cross-VPS identical path allowed
    expect(checkPasteSelfConflict(clipCopy, sameSess, '/srv')).toBe('源路径与目标目录相同')
    expect(checkPasteSelfConflict(clipCopy, sameSess, '/srv/app/nested')).toBe('不能将目录粘贴到其自身内部')
    expect(checkPasteSelfConflict(clipCopy, sameSess, '/tmp')).toBeNull()
    expect(checkPasteSelfConflict(clipCopy, otherSess, '/srv')).toBeNull()

    // Detects hidden-file and visible-file name conflicts
    const targetEntries = [makeEntry('/opt/.env', '.env'), makeEntry('/opt/readme.md', 'readme.md')]
    expect(findPasteNameConflicts(clipCopy.items, targetEntries)).toEqual(['.env'])

    clearSftpClipboardIfMatches(clipCut)
    expect(getSftpClipboard()).toBeNull()
  })

  it('parses POSIX mode strings and runs manual chmod RPC', async () => {
    expect(parseModeStringToOctal('-rwxr-xr-x', false)).toBe('0755')
    expect(parseModeStringToOctal('-rw-------', false)).toBe('0600')
    expect(parseModeStringToOctal('drwxr-x---', true)).toBe('0750')
    expect(parseModeStringToOctal('drwsr-xr-t', true)).toBe('5755')
    expect(parseModeStringToOctal('invalid', true)).toBe('0755')
    expect(parseModeStringToOctal('invalid', false)).toBe('0644')

    const SFTPChmod = vi.fn().mockResolvedValue(undefined)
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { SFTPChmod } } },
    }
    const loadDir = vi.fn().mockResolvedValue(undefined)
    const onToast = vi.fn()
    const actions = createSftpActions({
      sessionId: 'sess-chmod',
      getCurrentPath: () => '/srv',
      getEditingFile: () => null,
      addBusyPath: vi.fn(),
      removeBusyPath: vi.fn(),
      removeEntryLocally: vi.fn(),
      setEditingFile: vi.fn(),
      updateEditingFileIfCurrent: vi.fn(),
      beginSaving: () => true,
      endSaving: vi.fn(),
      loadDir,
      confirm: vi.fn().mockResolvedValue(true),
      prompt: vi.fn().mockResolvedValue('755'),
      onToast,
    })

    await actions.handleChmod(makeEntry('/srv/run.sh', 'run.sh'))
    expect(SFTPChmod).toHaveBeenCalledWith('sess-chmod', '/srv/run.sh', '0755')
    expect(onToast).toHaveBeenCalledWith('已修改权限为 0755')
    expect(loadDir).toHaveBeenCalled()
  })
})
