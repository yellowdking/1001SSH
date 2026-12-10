import React, { useCallback, useEffect, useRef, useState } from 'react'
import { FolderOpen, KeyRound, Loader2, Plus, SlidersHorizontal, Zap } from 'lucide-react'
import type { ServerView, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { KeyFormDrawer } from './KeyFormDrawer'
import { KeyCardItem } from './KeyCardItem'
import { KeyDeployModal } from './KeyDeployModal'
import { KeyUnlockModal } from './KeyUnlockModal'
import { promptQuickGenerateSSHKey, promptRenameSSHKey } from './keyVaultActions'

interface KeyVaultViewProps {
  keys: SSHKeyMeta[]
  servers: ServerView[]
  onRefresh: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const KeyVaultView: React.FC<KeyVaultViewProps> = ({ keys, servers, onRefresh, onToast }) => {
  const [mode, setMode] = useState<'none' | 'import' | 'generate'>('none')
  const [name, setName] = useState('')
  const [pemContent, setPemContent] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [comment, setComment] = useState('')
  const [algorithm, setAlgorithm] = useState<'ed25519' | 'rsa4096'>('ed25519')
  const [busy, setBusy] = useState(false)
  const [quickBusy, setQuickBusy] = useState(false)
  const [deployKey, setDeployKey] = useState<SSHKeyMeta | null>(null)
  const [unlockKey, setUnlockKey] = useState<SSHKeyMeta | null>(null)
  const { confirm, prompt, dialogNode } = useActionDialogs()

  const mountedRef = useRef(true)
  const busyRef = useRef(false)
  const quickBusyRef = useRef(false)
  const deletingIdsRef = useRef<Set<string>>(new Set())

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      busyRef.current = false
      quickBusyRef.current = false
      deletingIdsRef.current.clear()
    }
  }, [])

  const clearFormFields = () => {
    setName('')
    setPemContent('')
    setPassphrase('')
    setComment('')
    setAlgorithm('ed25519')
  }

  const resetForm = (force = false) => {
    if (!force && busyRef.current) return
    clearFormFields()
    setMode('none')
  }

  const switchMode = (nextMode: 'import' | 'generate') => {
    if (busyRef.current) return
    if (mode !== nextMode) {
      clearFormFields()
      setMode(nextMode)
    }
  }

  const handleQuickGenerate = async () => {
    await promptQuickGenerateSSHKey({
      prompt,
      generateSSHKey: api.generateSSHKey,
      hasServers: servers.length > 0,
      isBusy: () => quickBusyRef.current,
      setBusy: (next) => {
        quickBusyRef.current = next
        if (mountedRef.current) setQuickBusy(next)
      },
      isMounted: () => mountedRef.current,
      onRefresh,
      onOpenDeploy: setDeployKey,
      onToast,
    })
  }

  const handlePickKeyFile = async () => {
    if (busyRef.current) return
    const hasNativeImport = typeof window.go?.main?.App?.ImportSSHKeyFromFile === 'function'
    if (hasNativeImport) {
      const fromImportDrawer = mode === 'import'
      const targetName = fromImportDrawer ? name.trim() : ''
      const targetPass = fromImportDrawer ? passphrase : ''
      const targetComment = fromImportDrawer ? comment.trim() : ''
      busyRef.current = true
      setBusy(true)
      try {
        const imported = await api.importSSHKeyFromFile(targetName, targetPass, targetComment)
        if (!imported) return
        onRefresh()
        if (!mountedRef.current) return
        onToast(`已导入 SSH 私钥 "${imported.name}"`)
        if (fromImportDrawer) resetForm(true)
      } catch (err) {
        if (!mountedRef.current) return
        const msg = errMsg(err)
        if (!fromImportDrawer && /口令|passphrase/i.test(msg)) {
          clearFormFields()
          setMode('import')
          onToast('私钥受口令保护，请填写私钥口令后重试', 'error')
        } else {
          onToast(msg, 'error')
        }
      } finally {
        busyRef.current = false
        if (mountedRef.current) setBusy(false)
      }
      return
    }

    busyRef.current = true
    setBusy(true)
    try {
      const res = await api.pickAndReadSSHKeyFile()
      if (!mountedRef.current || res.cancelled === 'true') return
      const wasImport = mode === 'import'
      setPassphrase('')
      setPemContent(res.content || '')
      if (!wasImport) {
        setComment('')
        setAlgorithm('ed25519')
        setName(res.fileName ? res.fileName.replace(/\.(pem|key)$/i, '') : '')
      } else if (!name && res.fileName) {
        setName(res.fileName.replace(/\.(pem|key)$/i, ''))
      }
      setMode('import')
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      busyRef.current = false
      if (mountedRef.current) setBusy(false)
    }
  }

  const handleImportSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busyRef.current) return
    busyRef.current = true
    setBusy(true)
    try {
      await api.importSSHKeyFromText(name, pemContent, passphrase, comment)
      onRefresh()
      if (!mountedRef.current) return
      onToast('SSH 私钥已保存')
      resetForm(true)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      busyRef.current = false
      if (mountedRef.current) setBusy(false)
    }
  }

  const handleGenerateSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busyRef.current) return
    busyRef.current = true
    setBusy(true)
    try {
      const created = await api.generateSSHKey(name, algorithm, passphrase, comment)
      onRefresh()
      if (!mountedRef.current) return
      onToast(`已生成密钥 "${created.name}"`)
      resetForm(true)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      busyRef.current = false
      if (mountedRef.current) setBusy(false)
    }
  }

  const handleDelete = useCallback(async (k: SSHKeyMeta) => {
    if (k.usageCount > 0) {
      onToast('已关联服务器，已锁定', 'error')
      return
    }
    if (deletingIdsRef.current.has(k.id)) return
    const ok = await confirm({
      title: '删除 SSH 密钥',
      message: `确定要永久删除密钥 "${k.name}" 吗？`,
      confirmLabel: '删除',
    })
    if (!ok || !mountedRef.current || deletingIdsRef.current.has(k.id)) return
    deletingIdsRef.current.add(k.id)
    try {
      await api.deleteSSHKey(k.id)
      onRefresh()
      if (!mountedRef.current) return
      setDeployKey((prev) => (prev?.id === k.id ? null : prev))
      setUnlockKey((prev) => (prev?.id === k.id ? null : prev))
      onToast(`已删除密钥 ${k.name}`)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      deletingIdsRef.current.delete(k.id)
    }
  }, [confirm, onRefresh, onToast])

  const handleRename = useCallback(async (k: SSHKeyMeta) => {
    if (k.usageCount > 0) {
      onToast('已关联服务器，已锁定', 'error')
      return
    }
    await promptRenameSSHKey({
      key: k,
      prompt,
      renameSSHKey: api.renameSSHKey,
      isMounted: () => mountedRef.current,
      onRefresh,
      onRenamed: (updated) => setDeployKey((prev) => (prev && prev.id === updated.id ? updated : prev)),
      onToast,
    })
  }, [prompt, onRefresh, onToast])

  const handleSelectDeploy = useCallback((item: SSHKeyMeta) => setDeployKey(item), [])
  const handleSelectUnlock = useCallback((item: SSHKeyMeta) => setUnlockKey(item), [])
  const handleRenameCb = useCallback((item: SSHKeyMeta) => { void handleRename(item) }, [handleRename])
  const handleDeleteCb = useCallback((item: SSHKeyMeta) => { void handleDelete(item) }, [handleDelete])

  return (
    <div className="h-full overflow-y-auto p-6 bg-ag-bg ag-app-root">
      <div className="max-w-4xl mx-auto space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-300">
              <KeyRound className="w-5 h-5" />
            </div>
            <h1 className="text-lg font-semibold text-ag-text">SSH 密钥库</h1>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button onClick={() => void handleQuickGenerate()} disabled={quickBusy} className="ag-btn-primary">
              {quickBusy ? <Loader2 className="w-4 h-4 animate-spin" /> : <Zap className="w-4 h-4" />}
              {quickBusy ? '生成中...' : '一键生成密钥'}
            </button>
            <button onClick={() => void handlePickKeyFile()} disabled={busy} className="ag-btn-secondary"><FolderOpen className="w-4 h-4 text-sky-400" />从文件加载私钥</button>
            <button onClick={() => switchMode('import')} disabled={busy} className="ag-btn-secondary"><Plus className="w-4 h-4" />粘贴导入</button>
            <button onClick={() => switchMode('generate')} disabled={busy} className="ag-btn-secondary"><SlidersHorizontal className="w-3.5 h-3.5 text-ag-muted" />自定义生成</button>
          </div>
        </div>

        {mode !== 'none' && (
          <KeyFormDrawer mode={mode} name={name} pemContent={pemContent} passphrase={passphrase} comment={comment} algorithm={algorithm} busy={busy} onNameChange={setName} onPemChange={setPemContent} onPassphraseChange={setPassphrase} onCommentChange={setComment} onAlgorithmChange={setAlgorithm} onPickFile={() => void handlePickKeyFile()} onCancel={() => resetForm()} onSubmitImport={handleImportSubmit} onSubmitGenerate={handleGenerateSubmit} />
        )}

        {keys.length === 0 ? (
          <div className="rounded-2xl bg-ag-panel/70 border border-dashed border-ag-border py-14 text-center">
            <KeyRound className="w-8 h-8 text-ag-subtle mx-auto mb-3" />
            <p className="text-sm text-ag-muted mb-4">暂无 SSH 密钥</p>
            <div className="flex items-center justify-center gap-2">
              <button onClick={() => void handleQuickGenerate()} disabled={quickBusy} className="ag-btn-primary text-xs"><Zap className="w-3.5 h-3.5" />一键生成密钥</button>
              <button onClick={() => void handlePickKeyFile()} disabled={busy} className="ag-btn-secondary text-xs"><FolderOpen className="w-3.5 h-3.5 text-sky-400" />从文件加载私钥</button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-2.5">
            {keys.map((k) => (
              <KeyCardItem key={k.id} item={k} onDeploy={handleSelectDeploy} onUnlock={handleSelectUnlock} onRename={handleRenameCb} onDelete={handleDeleteCb} onToast={onToast} />
            ))}
          </div>
        )}
      </div>

      {deployKey && (
        <KeyDeployModal
          key={deployKey.id}
          open
          sshKey={deployKey}
          servers={servers}
          onClose={() => setDeployKey(null)}
          onDeployed={onRefresh}
          onToast={onToast}
        />
      )}
      {unlockKey && (
        <KeyUnlockModal
          key={unlockKey.id}
          open
          sshKey={unlockKey}
          servers={servers}
          onClose={() => setUnlockKey(null)}
          onUnlocked={onRefresh}
          onToast={onToast}
        />
      )}
      {dialogNode}
    </div>
  )
}
