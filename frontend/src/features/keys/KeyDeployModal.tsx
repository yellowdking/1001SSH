import React, { useEffect, useRef, useState } from 'react'
import { AlertCircle, CheckCircle2, KeyRound, Loader2, Server, UploadCloud, X } from 'lucide-react'
import type { KeyDeployResult, ServerView, SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import { ModalShell } from '../../shared/ModalShell'

interface Props {
  open: boolean
  sshKey: SSHKeyMeta | null
  servers: ServerView[]
  initialServerIds?: string[]
  zIndexClass?: string
  onClose: () => void
  onDeployed: () => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const KeyDeployModal: React.FC<Props> = ({ open, sshKey, servers, initialServerIds, zIndexClass = 'z-50', onClose, onDeployed, onToast }) => {
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [clearOldKeys, setClearOldKeys] = useState(false)
  const [changePort, setChangePort] = useState(false)
  const [portInput, setPortInput] = useState('')
  const [deploying, setDeploying] = useState(false)
  const [results, setResults] = useState<KeyDeployResult[] | null>(null)
  const mountedRef = useRef(true)
  const deployingRef = useRef(false)
  const reqGenRef = useRef(0)
  const serversRef = useRef(servers)
  serversRef.current = servers
  const initialServerIdsRef = useRef(initialServerIds)
  initialServerIdsRef.current = initialServerIds

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      reqGenRef.current++
      deployingRef.current = false
    }
  }, [])

  useEffect(() => {
    if (open) {
      reqGenRef.current++
      deployingRef.current = false
      setDeploying(false)
      const curServers = serversRef.current
      const validInitial = (initialServerIdsRef.current || []).filter((id) =>
        curServers.some((s) => s.id === id)
      )
      setSelectedIds(validInitial)
      setClearOldKeys(false)
      setChangePort(false)
      setPortInput('')
      setResults(null)
    }
  }, [open, sshKey?.id])

  if (!sshKey) return null

  const parsedPort = /^\d+$/.test(portInput) ? Number.parseInt(portInput, 10) : 0
  const portValid = !changePort || (Number.isInteger(parsedPort) && parsedPort >= 1 && parsedPort <= 65535)
  const targetPort = changePort ? parsedPort : 0

  const allSelected = servers.length > 0 && selectedIds.length === servers.length
  const toggleOne = (id: string) => {
    if (deployingRef.current) return
    setSelectedIds((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id]))
  }
  const toggleAll = () => {
    if (deployingRef.current) return
    setSelectedIds(allSelected ? [] : servers.map((s) => s.id))
  }
  const handleClose = () => {
    if (deployingRef.current || deploying) return
    onClose()
  }

  const handleDeploy = async () => {
    if (!selectedIds.length || !portValid || deployingRef.current) return
    const gen = ++reqGenRef.current
    const targetKeyId = sshKey.id
    deployingRef.current = true
    setDeploying(true)
    setResults(null)
    try {
      const res = await api.deploySSHKeyToServers(targetKeyId, selectedIds, targetPort, clearOldKeys)
      if (!mountedRef.current || reqGenRef.current !== gen) return
      setResults(res)
      const ok = res.filter((r) => r.ok).length
      const fail = res.length - ok
      onDeployed()
      onToast(
        fail === 0 ? '已部署' : `完成：${ok} 成功，${fail} 失败`,
        fail === 0 ? 'info' : 'error',
      )
    } catch (err) {
      if (!mountedRef.current || reqGenRef.current !== gen) return
      onToast(errMsg(err), 'error')
    } finally {
      if (reqGenRef.current === gen) {
        deployingRef.current = false
        if (mountedRef.current) setDeploying(false)
      }
    }
  }

  return (
    <ModalShell open={open} onClose={handleClose} zIndexClass={zIndexClass}>
      <div className="w-full max-w-lg rounded-2xl bg-ag-panel border border-ag-borderStrong shadow-ag overflow-hidden flex flex-col max-h-[85vh]">
        <div className="px-5 py-4 border-b border-ag-border flex items-center justify-between bg-ag-sidebar">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-indigo-300 shrink-0"><UploadCloud className="w-4 h-4" /></div>
            <div className="min-w-0">
              <h3 className="text-sm font-semibold text-ag-text truncate">部署密钥</h3>
              <p className="text-[11px] text-ag-muted flex items-center gap-1.5 truncate">
                <KeyRound className="w-3 h-3 text-indigo-400 shrink-0" />
                <span className="truncate">{sshKey.name}</span>
              </p>
            </div>
          </div>
          <button type="button" disabled={deploying} onClick={handleClose} aria-label="关闭密钥部署窗口" className="p-1.5 rounded-lg hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 disabled:cursor-not-allowed"><X className="w-4 h-4" /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-5 space-y-4">
          {servers.length === 0 ? (
            <div className="rounded-xl bg-ag-input border border-dashed border-ag-border py-10 text-center">
              <Server className="w-7 h-7 text-ag-subtle mx-auto mb-2" />
              <p className="text-xs text-ag-muted">暂无主机</p>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between">
                <span className="text-xs text-ag-muted">选择主机 ({selectedIds.length}/{servers.length})</span>
                <button type="button" disabled={deploying} onClick={toggleAll} className="text-xs text-indigo-400 hover:text-indigo-300 disabled:opacity-40 disabled:cursor-not-allowed">{allSelected ? '取消全选' : '全选'}</button>
              </div>
              <div className="rounded-xl bg-ag-input border border-ag-border divide-y divide-ag-border/70 max-h-60 overflow-y-auto">
                {servers.map((s) => (
                  <label key={s.id} className="flex items-center gap-3 px-3.5 py-2.5 cursor-pointer hover:bg-ag-hover/40">
                    <input type="checkbox" checked={selectedIds.includes(s.id)} disabled={deploying} onChange={() => toggleOne(s.id)} className="w-4 h-4 accent-indigo-500 shrink-0" />
                    <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: s.color || '#6366f1' }} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-medium text-ag-text truncate">{s.name}</span>
                        {s.sshKeyId === sshKey.id && <span className="text-[10px] px-1.5 rounded bg-emerald-500/[0.12] text-emerald-300 border border-emerald-500/20">已关联</span>}
                      </div>
                      <div className="text-[11px] font-mono text-ag-subtle truncate">{s.username}@{s.host}:{s.port}</div>
                    </div>
                  </label>
                ))}
              </div>

              <div className="space-y-2.5 pt-0.5">
                <label className="flex items-center justify-between gap-2 text-xs text-ag-text cursor-pointer select-none">
                  <span>清除原有密钥</span>
                  <input
                    type="checkbox"
                    checked={clearOldKeys}
                    disabled={deploying}
                    onChange={(e) => setClearOldKeys(e.target.checked)}
                    className="w-4 h-4 accent-indigo-500 shrink-0"
                  />
                </label>
                <label className="flex items-center justify-between gap-2 text-xs text-ag-text cursor-pointer select-none">
                  <span>修改 SSH 端口</span>
                  <input
                    type="checkbox"
                    checked={changePort}
                    disabled={deploying}
                    onChange={(e) => setChangePort(e.target.checked)}
                    className="w-4 h-4 accent-indigo-500 shrink-0"
                  />
                </label>
                {changePort && (
                  <input
                    type="text"
                    inputMode="numeric"
                    disabled={deploying}
                    placeholder="端口 (1-65535)"
                    value={portInput}
                    onChange={(e) => setPortInput(e.target.value.replace(/\D/g, '').slice(0, 5))}
                    className="ag-input font-mono text-xs disabled:opacity-60"
                  />
                )}
              </div>
            </>
          )}

          {results && results.length > 0 && (
            <div className="space-y-1.5 max-h-40 overflow-y-auto">
              {results.map((r) => (
                <div key={r.serverId} className={`flex items-start gap-2 rounded-xl px-3 py-2 text-xs border ${r.ok ? 'bg-emerald-500/10 border-emerald-500/25 text-emerald-200' : 'bg-rose-500/10 border-rose-500/25 text-rose-200'}`}>
                  {r.ok ? <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" /> : <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />}
                  <div className="min-w-0 flex-1"><span className="font-medium">{r.serverName}</span> · <span className="break-all opacity-90">{r.message}</span></div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 border-t border-ag-border flex justify-end gap-2 bg-ag-sidebar">
          <button type="button" disabled={deploying} onClick={handleClose} className="ag-btn-ghost disabled:opacity-40 disabled:cursor-not-allowed">关闭</button>
          <button type="button" disabled={deploying || !selectedIds.length || !portValid} onClick={() => void handleDeploy()} className="ag-btn-primary">
            {deploying ? <Loader2 className="w-4 h-4 animate-spin" /> : <UploadCloud className="w-4 h-4" />}
            {deploying ? '部署中...' : '部署'}
          </button>
        </div>
      </div>
    </ModalShell>
  )
}
