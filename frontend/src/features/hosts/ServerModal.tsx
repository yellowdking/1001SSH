import React, { useEffect, useMemo, useRef, useState } from 'react'
import { AlertCircle, CheckCircle2, Globe, KeyRound, Loader2, Server, Sliders, Waypoints, X } from 'lucide-react'
import type { ServerSaveRequest, ServerView, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { useActionDialogs } from '../../shared/hooks/useActionDialogs'
import { ModalShell } from '../../shared/ModalShell'
import { getAvailableJumpServers, isServerConnectionDirty, isServerFormDirty, makeInitialServerForm } from './serverForm'
import { ServerBasicTab } from './ServerBasicTab'
import { ServerProxyTab } from './ServerProxyTab'
import { ServerJumpTab } from './ServerJumpTab'
import { ServerAdvancedTab } from './ServerAdvancedTab'
import { ClearHostCacheButton } from '../settings/SshCacheSection'

interface Props {
  open: boolean
  editingServer: ServerView | null
  allServers: ServerView[]
  sshKeys: SSHKeyMeta[]
  defaultKeepAliveSeconds?: number
  onClose: () => void
  onSaved: (saved: ServerView) => void
  onKeyDeployed?: () => void
  onGoToKeyVault: () => void
}

export const ServerModal: React.FC<Props> = ({
  open, editingServer, allServers, sshKeys, defaultKeepAliveSeconds = 30, onClose, onSaved, onKeyDeployed, onGoToKeyVault,
}) => {
  const [tab, setTab] = useState<'basic' | 'proxy' | 'jump' | 'advanced'>('basic')
  const [baselineServer, setBaselineServer] = useState<ServerView | null>(editingServer)
  const [form, setForm] = useState<ServerSaveRequest>(() => makeInitialServerForm(editingServer, defaultKeepAliveSeconds))
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [deploying, setDeploying] = useState(false)
  const [clearOldKeys, setClearOldKeys] = useState(false)
  const [deployMsg, setDeployMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null)

  const mountedRef = useRef(true)
  const sessionGenRef = useRef(0)
  const savingRef = useRef(false)
  const testingRef = useRef(false)
  const deployingRef = useRef(false)
  const confirmingCloseRef = useRef(false)
  const { confirm, dialogNode } = useActionDialogs()

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      sessionGenRef.current++
      savingRef.current = false
      testingRef.current = false
      deployingRef.current = false
    }
  }, [])

  useEffect(() => {
    sessionGenRef.current++
    savingRef.current = false
    testingRef.current = false
    deployingRef.current = false
    setSaving(false)
    setTesting(false)
    setDeploying(false)
    setClearOldKeys(false)
    setDeployMsg(null)
    if (!open) return
    setBaselineServer(editingServer)
    setForm(makeInitialServerForm(editingServer, defaultKeepAliveSeconds))
    setTab('basic')
    setNotice(null)
  }, [open, editingServer?.id, defaultKeepAliveSeconds])

  useEffect(() => {
    setDeployMsg(null)
  }, [form.sshKeyId, editingServer?.id])

  const jumpServers = useMemo(
    () => getAvailableJumpServers(allServers, editingServer?.id),
    [allServers, editingServer?.id]
  )
  const connectionDirty = useMemo(
    () => isServerConnectionDirty(form, baselineServer, defaultKeepAliveSeconds),
    [form, baselineServer, defaultKeepAliveSeconds]
  )
  const formDirty = useMemo(
    () => isServerFormDirty(form, baselineServer, defaultKeepAliveSeconds),
    [form, baselineServer, defaultKeepAliveSeconds]
  )

  const isValidInt = (n: number, min: number, max: number) =>
    Number.isInteger(n) && n >= min && n <= max

  const validateForm = (): boolean => {
    if (!form.host.trim()) {
      setTab('basic')
      setNotice({ ok: false, text: '请填写主机地址' })
      return false
    }
    if (!isValidInt(form.port, 1, 65535)) {
      setTab('basic')
      setNotice({ ok: false, text: 'SSH 端口必须为 1–65535 之间的整数' })
      return false
    }
    if (form.authType === 'key') {
      if (!form.sshKeyId.trim() || !sshKeys.some((k) => k.id === form.sshKeyId)) {
        setTab('basic')
        setNotice({ ok: false, text: '请选择有效的 SSH 密钥' })
        return false
      }
    } else if (form.authType === 'both' && form.sshKeyId.trim() && !sshKeys.some((k) => k.id === form.sshKeyId)) {
      setTab('basic')
      setNotice({ ok: false, text: '原关联的 SSH 密钥已删除或不可用，请重新选择' })
      return false
    }
    if (form.proxy.type !== 'none') {
      if (!form.proxy.host.trim()) {
        setTab('proxy')
        setNotice({ ok: false, text: '请填写代理服务器地址' })
        return false
      }
      if (!isValidInt(form.proxy.port, 1, 65535)) {
        setTab('proxy')
        setNotice({ ok: false, text: '代理端口必须为 1–65535 之间的整数' })
        return false
      }
    }
    if (form.jumpHost.mode === 'server') {
      if (!form.jumpHost.serverId.trim()) {
        setTab('jump')
        setNotice({ ok: false, text: '请选择一台已保存的跳板服务器' })
        return false
      }
      if (!jumpServers.some((s) => s.id === form.jumpHost.serverId)) {
        setTab('jump')
        setNotice({ ok: false, text: '所选跳板服务器不可用或会形成循环跳板链路，请重新选择' })
        return false
      }
    }
    if (form.jumpHost.mode === 'custom') {
      if (!form.jumpHost.host.trim()) {
        setTab('jump')
        setNotice({ ok: false, text: '请填写自定义跳板机地址' })
        return false
      }
      if (!isValidInt(form.jumpHost.port, 1, 65535)) {
        setTab('jump')
        setNotice({ ok: false, text: '跳板机端口必须为 1–65535 之间的整数' })
        return false
      }
      if (form.jumpHost.authType === 'key') {
        if (!form.jumpHost.sshKeyId.trim() || !sshKeys.some((k) => k.id === form.jumpHost.sshKeyId)) {
          setTab('jump')
          setNotice({ ok: false, text: '请为自定义跳板机选择有效的 SSH 密钥' })
          return false
        }
      } else if (
        form.jumpHost.authType === 'both' &&
        form.jumpHost.sshKeyId.trim() &&
        !sshKeys.some((k) => k.id === form.jumpHost.sshKeyId)
      ) {
        setTab('jump')
        setNotice({ ok: false, text: '跳板机原关联的 SSH 密钥已删除或不可用，请重新选择' })
        return false
      }
    }
    if (!isValidInt(form.timeoutSeconds, 5, 120)) {
      setTab('advanced')
      setNotice({ ok: false, text: '连接超时必须为 5–120 秒之间的整数' })
      return false
    }
    if (!isValidInt(form.keepAliveSeconds, 5, 300)) {
      setTab('advanced')
      setNotice({ ok: false, text: '心跳保活间隔必须为 5–300 秒之间的整数' })
      return false
    }
    return true
  }

  const buildSanitizedPayload = (): ServerSaveRequest => ({
    ...form,
    password: form.authType === 'key' ? '' : form.password,
    keepExistingPassword: form.authType === 'key' ? false : form.keepExistingPassword,
    proxy: {
      ...form.proxy,
      port: isValidInt(form.proxy.port, 1, 65535) ? form.proxy.port : 7890,
      password: form.proxy.type === 'none' ? '' : form.proxy.password,
      keepExistingPassword: form.proxy.type === 'none' ? false : form.proxy.keepExistingPassword,
    },
    jumpHost: {
      ...form.jumpHost,
      port: isValidInt(form.jumpHost.port, 1, 65535) ? form.jumpHost.port : 22,
      password: form.jumpHost.mode !== 'custom' || form.jumpHost.authType === 'key' ? '' : form.jumpHost.password,
      keepExistingPassword:
        form.jumpHost.mode !== 'custom' || form.jumpHost.authType === 'key'
          ? false
          : form.jumpHost.keepExistingPassword,
    },
  })

  const closeBlocked = saving || deploying

  const confirmDiscardIfDirty = async (): Promise<boolean> => {
    if (!formDirty) return true
    if (confirmingCloseRef.current) return false
    confirmingCloseRef.current = true
    try {
      const ok = await confirm({
        title: '放弃未保存的修改',
        message: '服务器配置有未保存的修改，确定放弃并关闭吗？',
        confirmLabel: '放弃并关闭',
      })
      return ok && mountedRef.current
    } finally {
      confirmingCloseRef.current = false
    }
  }

  const handleClose = async () => {
    if (savingRef.current || deployingRef.current) return
    if (!(await confirmDiscardIfDirty())) return
    onClose()
  }

  const handleGoToKeyVault = async () => {
    if (savingRef.current || deployingRef.current) return
    if (!(await confirmDiscardIfDirty())) return
    onClose()
    onGoToKeyVault()
  }

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault()
    if (savingRef.current || testingRef.current || deployingRef.current) return
    setNotice(null)
    if (!validateForm()) return
    const gen = sessionGenRef.current
    savingRef.current = true
    setSaving(true)
    try {
      const saved = await api.saveServer(buildSanitizedPayload())
      if (!mountedRef.current || sessionGenRef.current !== gen) return
      onSaved(saved)
      savingRef.current = false
      setSaving(false)
      onClose()
    } catch (err) {
      if (mountedRef.current && sessionGenRef.current === gen) {
        setNotice({ ok: false, text: errMsg(err) })
      }
    } finally {
      if (sessionGenRef.current === gen) {
        savingRef.current = false
        if (mountedRef.current) setSaving(false)
      }
    }
  }

  const handleTest = async () => {
    if (testingRef.current || savingRef.current || deployingRef.current) return
    setNotice(null)
    if (!validateForm()) return
    const gen = sessionGenRef.current
    testingRef.current = true
    setTesting(true)
    try {
      const text = await api.testServerConnection(buildSanitizedPayload())
      if (!mountedRef.current || sessionGenRef.current !== gen) return
      setNotice({ ok: true, text })
    } catch (err) {
      if (mountedRef.current && sessionGenRef.current === gen) {
        setNotice({ ok: false, text: errMsg(err) })
      }
    } finally {
      if (sessionGenRef.current === gen) {
        testingRef.current = false
        if (mountedRef.current) setTesting(false)
      }
    }
  }

  const handleQuickDeploy = async () => {
    if (
      !editingServer ||
      !form.sshKeyId ||
      !sshKeys.some((k) => k.id === form.sshKeyId) ||
      connectionDirty ||
      deployingRef.current ||
      savingRef.current ||
      testingRef.current
    ) {
      return
    }
    const gen = sessionGenRef.current
    const targetKeyId = form.sshKeyId
    deployingRef.current = true
    setDeploying(true)
    setDeployMsg(null)
    try {
      const [first] = await api.deploySSHKeyToServers(targetKeyId, [editingServer.id], 0, clearOldKeys)
      if (!mountedRef.current || sessionGenRef.current !== gen) return
      if (first?.ok) {
        setBaselineServer((prev) =>
          prev ? { ...prev, authType: 'key', sshKeyId: targetKeyId, hasPassword: false } : prev
        )
        setForm((prev) => ({
          ...prev,
          authType: 'key',
          sshKeyId: targetKeyId,
          password: '',
          keepExistingPassword: false,
        }))
        onKeyDeployed?.()
      }
      setDeployMsg(first ? { ok: first.ok, text: first.message } : { ok: true, text: '已部署' })
    } catch (err) {
      if (mountedRef.current && sessionGenRef.current === gen) {
        setDeployMsg({ ok: false, text: errMsg(err) })
      }
    } finally {
      if (sessionGenRef.current === gen) {
        deployingRef.current = false
        if (mountedRef.current) setDeploying(false)
      }
    }
  }

  const tabs = [
    { id: 'basic', label: '基本与认证', icon: <KeyRound className="w-3.5 h-3.5" /> },
    { id: 'proxy', label: '代理', icon: <Globe className="w-3.5 h-3.5" /> },
    { id: 'jump', label: '跳板机', icon: <Waypoints className="w-3.5 h-3.5" /> },
    { id: 'advanced', label: '高级选项', icon: <Sliders className="w-3.5 h-3.5" /> },
  ] as const

  const anyBusy = saving || testing || deploying

  return (
    <ModalShell open={open} onClose={() => { void handleClose() }}>
      <div className="w-full max-w-2xl bg-ag-panel border border-ag-borderStrong rounded-2xl shadow-ag overflow-hidden flex flex-col max-h-[90vh]">
        <div className="px-5 py-4 border-b border-ag-border flex items-center justify-between bg-ag-sidebar">
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-300"><Server className="w-4 h-4" /></div>
            <h2 className="text-sm font-semibold text-ag-text">{editingServer ? `编辑服务器 · ${editingServer.name}` : '添加服务器连接'}</h2>
          </div>
          <button type="button" disabled={closeBlocked} onClick={() => { void handleClose() }} aria-label="关闭服务器配置窗口" className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 disabled:cursor-not-allowed"><X className="w-4 h-4" /></button>
        </div>

        <div className="px-5 pt-3 border-b border-ag-border flex items-center gap-1 bg-ag-sidebar/60">
          {tabs.map((t) => (
            <button key={t.id} type="button" onClick={() => setTab(t.id)} className={`flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-t-lg border-b-2 transition ${tab === t.id ? 'border-indigo-400 text-indigo-200 bg-ag-panel' : 'border-transparent text-ag-muted hover:text-ag-text'}`}>
              {t.icon}{t.label}
            </button>
          ))}
        </div>

        <form
          noValidate
          onSubmit={(e) => void handleSave(e)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) return
            if ((e.metaKey || e.ctrlKey) && e.key === 'Enter' && !anyBusy) {
              e.preventDefault()
              void handleSave(e)
            }
          }}
          className="flex-1 overflow-y-auto p-5 space-y-4"
        >
          {tab === 'basic' && (
            <ServerBasicTab
              form={form}
              editingServer={baselineServer}
              sshKeys={sshKeys}
              deploying={deploying}
              clearOldKeys={clearOldKeys}
              onClearOldKeysChange={setClearOldKeys}
              deployMsg={deployMsg}
              connectionDirty={connectionDirty}
              disableQuickDeploy={anyBusy || connectionDirty}
              disableKeyVaultLink={closeBlocked}
              onQuickDeploy={() => void handleQuickDeploy()}
              onChange={setForm}
              onGoToKeyVault={() => { void handleGoToKeyVault() }}
            />
          )}
          {tab === 'proxy' && <ServerProxyTab form={form} editingServer={baselineServer} onChange={setForm} />}
          {tab === 'jump' && <ServerJumpTab form={form} editingServer={baselineServer} availableJumpServers={jumpServers} sshKeys={sshKeys} onChange={setForm} />}
          {tab === 'advanced' && <ServerAdvancedTab form={form} defaultKeepAliveSeconds={defaultKeepAliveSeconds} onChange={setForm} />}

          {notice && (
            <div className={`flex items-start gap-2 p-3 rounded-xl text-xs border ${notice.ok ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-rose-500/10 border-rose-500/30 text-rose-300'}`}>
              {notice.ok ? <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" /> : <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />}
              <span className="break-all">{notice.text}</span>
            </div>
          )}

          <div className="pt-3 border-t border-ag-border flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <button type="button" onClick={() => void handleTest()} disabled={anyBusy} className="ag-btn-secondary">
                {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />}测试连接
              </button>
              {(editingServer || form.host.trim()) && <ClearHostCacheButton host={form.host} port={isValidInt(form.port, 1, 65535) ? form.port : 22} onResult={setNotice} />}
            </div>
            <div className="flex items-center gap-2">
              <button type="button" disabled={closeBlocked} onClick={() => { void handleClose() }} className="ag-btn-ghost">取消</button>
              <button type="submit" disabled={anyBusy} className="ag-btn-primary">{saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}保存服务器</button>
            </div>
          </div>
        </form>
      </div>
      {dialogNode}
    </ModalShell>
  )
}
