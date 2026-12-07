import type { SSHKeyMeta } from '../../types'
import type { PromptOptions } from '../../shared/hooks/useActionDialogs'
import { errMsg } from '../../shared/utils/errors'

export async function promptRenameSSHKey(opts: {
  key: SSHKeyMeta
  prompt: (p: PromptOptions) => Promise<string | null>
  renameSSHKey: (id: string, name: string) => Promise<SSHKeyMeta>
  isMounted: () => boolean
  onRefresh: () => void
  onRenamed?: (updated: SSHKeyMeta) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}): Promise<void> {
  const next = await opts.prompt({
    title: '重命名密钥',
    defaultValue: opts.key.name,
    placeholder: '密钥名称',
    confirmLabel: '保存',
    validate: (v) => (!v.trim() ? '请输入名称' : null),
  })
  if (next === null || !opts.isMounted()) return
  const trimmed = next.trim()
  if (!trimmed) return
  try {
    const updated = await opts.renameSSHKey(opts.key.id, trimmed)
    opts.onRefresh()
    if (!opts.isMounted()) return
    opts.onRenamed?.(updated)
    opts.onToast('已重命名')
  } catch (err) {
    if (opts.isMounted()) opts.onToast(errMsg(err), 'error')
  }
}

export async function promptQuickGenerateSSHKey(opts: {
  prompt: (p: PromptOptions) => Promise<string | null>
  generateSSHKey: (name: string, algo: string, pass: string, comment: string) => Promise<SSHKeyMeta>
  hasServers: boolean
  isBusy: () => boolean
  setBusy: (busy: boolean) => void
  isMounted: () => boolean
  onRefresh: () => void
  onOpenDeploy: (created: SSHKeyMeta) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}): Promise<void> {
  if (opts.isBusy()) return
  const inputName = await opts.prompt({
    title: '生成密钥',
    defaultValue: '',
    placeholder: '密钥名称（留空自动命名）',
    confirmLabel: '生成',
    cancelLabel: '取消',
  })
  if (inputName === null || !opts.isMounted() || opts.isBusy()) return
  opts.setBusy(true)
  try {
    const created = await opts.generateSSHKey(inputName.trim(), 'ed25519', '', '')
    opts.onRefresh()
    if (!opts.isMounted()) return
    opts.onToast(`已生成密钥 "${created.name}"`)
    if (opts.hasServers) {
      opts.onOpenDeploy(created)
    }
  } catch (err) {
    if (opts.isMounted()) opts.onToast(errMsg(err), 'error')
  } finally {
    opts.setBusy(false)
  }
}
