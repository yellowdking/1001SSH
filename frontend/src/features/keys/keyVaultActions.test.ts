import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { ServerView, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { KeyCardItem } from './KeyCardItem'
import { QrCodeSvg } from '../../shared/QrCodeSvg'
import { ServerBasicTab } from '../hosts/ServerBasicTab'
import { SyncPreviewCard } from '../sync/SyncPreviewCard'
import { SyncReceiveTab } from '../sync/SyncReceiveTab'
import { makeInitialServerForm } from '../hosts/serverForm'
import { promptQuickGenerateSSHKey, promptRenameSSHKey } from './keyVaultActions'
import type { PromptOptions } from '../../shared/hooks/useActionDialogs'

function makeKey(overrides: Partial<SSHKeyMeta> = {}): SSHKeyMeta {
  return {
    id: 'key-1',
    name: 'id_ed25519_vps2',
    keyType: 'ssh-ed25519',
    fingerprint: 'SHA256:abcdef123456',
    publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey',
    hasPassphrase: false,
    comment: '',
    usageCount: 2,
    createdAt: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

function makeServer(): ServerView {
  return {
    id: 'srv-1',
    name: 'HK-Prod',
    group: '',
    color: '#6366f1',
    host: '198.51.100.10',
    port: 22,
    username: 'root',
    authType: 'key',
    hasPassword: false,
    sshKeyId: 'key-1',
    proxy: { type: 'none', host: '', port: 0, username: '', hasPassword: false },
    jumpHost: { mode: 'none', serverId: '', host: '', port: 22, username: 'root', authType: 'password', hasPassword: false, sshKeyId: '', useMainProxy: true },
    timeoutSeconds: 15,
    keepAliveSeconds: 30,
    defaultRemotePath: '',
    startupCommand: '',
    notes: '',
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
  }
}

describe('keyVaultActions & SSH key deploy RPC bindings', () => {
  afterEach(() => {
    delete (globalThis as unknown as { window?: unknown }).window
    vi.restoreAllMocks()
  })

  it('validates and renames an SSH key via promptRenameSSHKey and aborts on cancel', async () => {
    const key = makeKey()
    let capturedOpts: PromptOptions | null = null
    const renameSSHKey = vi.fn().mockResolvedValue({ ...key, name: '香港生产机' })
    const onRefresh = vi.fn()
    const onRenamed = vi.fn()
    const onToast = vi.fn()

    // 1. Cancel returns null -> no RPC call
    await promptRenameSSHKey({
      key,
      prompt: async (opts) => {
        capturedOpts = opts
        return null
      },
      renameSSHKey,
      isMounted: () => true,
      onRefresh,
      onRenamed,
      onToast,
    })
    expect(capturedOpts).not.toBeNull()
    expect(capturedOpts!.title).toBe('重命名密钥')
    expect(capturedOpts!.defaultValue).toBe('id_ed25519_vps2')
    expect(capturedOpts!.placeholder).toBe('密钥名称')
    expect(capturedOpts!.confirmLabel).toBe('保存')
    expect(capturedOpts!.validate?.('   ')).toBe('请输入名称')
    expect(capturedOpts!.validate?.('香港生产机')).toBeNull()
    expect(renameSSHKey).not.toHaveBeenCalled()

    // 2. Confirm trims input -> calls renameSSHKey, refreshes, and toasts '已重命名'
    await promptRenameSSHKey({
      key,
      prompt: async () => '  香港生产机  ',
      renameSSHKey,
      isMounted: () => true,
      onRefresh,
      onRenamed,
      onToast,
    })
    expect(renameSSHKey).toHaveBeenCalledWith('key-1', '香港生产机')
    expect(onRefresh).toHaveBeenCalledTimes(1)
    expect(onRenamed).toHaveBeenCalledWith(expect.objectContaining({ id: 'key-1', name: '香港生产机' }))
    expect(onToast).toHaveBeenCalledWith('已重命名')
  })

  it('prompts for optional key name BEFORE one-click generation and opens deploy modal when servers exist', async () => {
    const callOrder: string[] = []
    let busy = false
    const created = makeKey({ id: 'key-new', name: 'ed25519' })
    const generateSSHKey = vi.fn(async () => {
      callOrder.push('generate')
      return created
    })
    const onRefresh = vi.fn()
    const onOpenDeploy = vi.fn()
    const onToast = vi.fn()

    // 1. Cancelled prompt -> aborts before generateSSHKey
    await promptQuickGenerateSSHKey({
      prompt: async (opts) => {
        expect(opts).toEqual({
          title: '生成密钥',
          defaultValue: '',
          placeholder: '密钥名称（留空自动命名）',
          confirmLabel: '生成',
          cancelLabel: '取消',
        })
        callOrder.push('prompt-cancel')
        return null
      },
      generateSSHKey,
      hasServers: true,
      isBusy: () => busy,
      setBusy: (v) => { busy = v },
      isMounted: () => true,
      onRefresh,
      onOpenDeploy,
      onToast,
    })
    expect(generateSSHKey).not.toHaveBeenCalled()
    expect(busy).toBe(false)

    // 2. Blank input -> passes '' to generateSSHKey, refreshes, opens deploy modal
    await promptQuickGenerateSSHKey({
      prompt: async () => {
        callOrder.push('prompt-confirm')
        return '   '
      },
      generateSSHKey,
      hasServers: true,
      isBusy: () => busy,
      setBusy: (v) => { busy = v },
      isMounted: () => true,
      onRefresh,
      onOpenDeploy,
      onToast,
    })
    expect(callOrder).toEqual(['prompt-cancel', 'prompt-confirm', 'generate'])
    expect(generateSSHKey).toHaveBeenCalledWith('', 'ed25519', '', '')
    expect(onRefresh).toHaveBeenCalledTimes(1)
    expect(onOpenDeploy).toHaveBeenCalledWith(created)
    expect(busy).toBe(false)
  })

  it('wires RenameSSHKey, DeploySSHKeyToServers(clearOldKeys), and UnlockSSHKeyToPassword through wailsApi', async () => {
    const RenameSSHKey = vi.fn().mockResolvedValue(makeKey({ name: 'prod' }))
    const DeploySSHKeyToServers = vi.fn().mockResolvedValue([])
    const UnlockSSHKeyToPassword = vi.fn().mockResolvedValue([{ serverId: 'srv-1', serverName: 'prod', ok: true, message: '已恢复密码登录' }])
    ;(globalThis as unknown as { window: unknown }).window = {
      go: { main: { App: { RenameSSHKey, DeploySSHKeyToServers, UnlockSSHKeyToPassword } } },
    }

    await api.renameSSHKey('key-1', 'prod')
    expect(RenameSSHKey).toHaveBeenCalledWith('key-1', 'prod')

    await api.deploySSHKeyToServers('key-1', ['srv-1'], 0)
    expect(DeploySSHKeyToServers).toHaveBeenLastCalledWith('key-1', ['srv-1'], 0, false)

    await api.deploySSHKeyToServers('key-1', ['srv-1'], 2222, true)
    expect(DeploySSHKeyToServers).toHaveBeenLastCalledWith('key-1', ['srv-1'], 2222, true)

    await api.unlockSSHKeyToPassword('key-1', ['srv-1'], 'NewPass!123')
    expect(UnlockSSHKeyToPassword).toHaveBeenLastCalledWith('key-1', ['srv-1'], 'NewPass!123')
  })

  it('renders unlocked vs locked actions on KeyCardItem and clearOldKeys option on ServerBasicTab', () => {
    const unlockedHtml = renderToStaticMarkup(
      React.createElement(KeyCardItem, {
        item: makeKey({ usageCount: 0 }),
        onDeploy: () => {},
        onRename: () => {},
        onDelete: () => {},
      }),
    )
    expect(unlockedHtml).toContain('title="重命名"')
    expect(unlockedHtml).toContain('aria-label="重命名密钥 id_ed25519_vps2"')
    expect(unlockedHtml).not.toContain('已锁定')
    expect(unlockedHtml).not.toContain('SHA256:')

    const lockedHtml = renderToStaticMarkup(
      React.createElement(KeyCardItem, {
        item: makeKey({ usageCount: 2 }),
        onDeploy: () => {},
        onUnlock: () => {},
        onRename: () => {},
        onDelete: () => {},
      }),
    )
    expect(lockedHtml).toContain('已锁定')
    expect(lockedHtml).toContain('aria-label="解锁密钥 id_ed25519_vps2"')
    expect(lockedHtml).toContain('title="已关联服务器，已锁定"')
    expect(lockedHtml).toContain('disabled=""')
    expect(lockedHtml).not.toContain('SHA256:')

    const srv = makeServer()
    const tabHtml = renderToStaticMarkup(
      React.createElement(ServerBasicTab, {
        form: makeInitialServerForm(srv, 30),
        editingServer: srv,
        sshKeys: [makeKey()],
        deploying: false,
        clearOldKeys: true,
        onClearOldKeysChange: () => {},
        deployMsg: null,
        connectionDirty: false,
        disableQuickDeploy: false,
        onQuickDeploy: () => {},
        onChange: () => {},
        onGoToKeyVault: () => {},
      }),
    )
    expect(tabHtml).toContain('部署密钥')
    expect(tabHtml).toContain('清除原有密钥')
    expect(tabHtml).not.toContain('authorized_keys')
  })

  it('renders minimalist Sync UI without initial hidden-tab autoFocus theft', () => {
    const qrHtml = renderToStaticMarkup(
      React.createElement(QrCodeSvg, {
        value: 'synctool://pair?r=DEMO1234#s=secret',
      }),
    )
    expect(qrHtml).toContain('aria-label="Sync pairing QR code"')
    expect(qrHtml).not.toContain('secret')

    const previewHtml = renderToStaticMarkup(
      React.createElement(SyncPreviewCard, {
        preview: {
          previewId: 'prev-1',
          schemaVersion: 1,
          exportedAt: '2026-01-01T00:00:00Z',
          sourcePlatform: 'darwin',
          sourceDevice: 'MacBook Pro',
          serverCount: 3,
          keyCount: 1,
          shortcutCount: 4,
          templateCount: 2,
        },
        mode: 'merge',
        applying: false,
        onModeChange: () => {},
        onDiscard: () => {},
        onApply: () => {},
      }),
    )
    expect(previewHtml).toContain('保留本机现有配置')
    expect(previewHtml).not.toContain('合并新增与更新项')

    const receiveHtml = renderToStaticMarkup(
      React.createElement(SyncReceiveTab, {
        active: false,
        onSynced: () => {},
        onToast: () => {},
      }),
    )
    expect(receiveHtml).not.toContain('autofocus')
  })

  it('renders KeyCardItem unlocked after bound server deletion drops usageCount to 0', () => {
    const afterDeleteHtml = renderToStaticMarkup(
      React.createElement(KeyCardItem, {
        item: makeKey({ usageCount: 0 }),
        onDeploy: () => {},
        onRename: () => {},
        onDelete: () => {},
      }),
    )
    expect(afterDeleteHtml).toContain('title="删除密钥"')
    expect(afterDeleteHtml).not.toContain('disabled=""')
    expect(afterDeleteHtml).toContain('关联 0 台服务器')
  })
})
