import React, { useEffect, useRef, useState } from 'react'
import { Download, Loader2, Upload } from 'lucide-react'
import type { BackupFilePickResult } from '../../types'
import { errMsg } from '../../shared/utils/errors'
import { api } from '../../wailsApi'

interface Props {
  onImported: () => void
  onBusyChange?: (busy: boolean) => void
  onToast: (msg: string, type?: 'info' | 'error') => void
}

export const ConfigBackupSection: React.FC<Props> = ({ onImported, onBusyChange, onToast }) => {
  const [panel, setPanel] = useState<'none' | 'export' | 'import'>('none')
  const [exportPassword, setExportPassword] = useState('')
  const [picked, setPicked] = useState<BackupFilePickResult | null>(null)
  const [importMode, setImportMode] = useState<'merge' | 'overwrite'>('merge')
  const [importPassword, setImportPassword] = useState('')
  const [busy, setBusy] = useState(false)

  const mountedRef = useRef(true)
  const busyRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      if (busyRef.current) onBusyChange?.(false)
    }
  }, [onBusyChange])

  const setBusyState = (next: boolean) => {
    busyRef.current = next
    if (mountedRef.current) setBusy(next)
    onBusyChange?.(next)
  }

  const reset = () => {
    setPanel('none')
    setExportPassword('')
    setPicked(null)
    setImportMode('merge')
    setImportPassword('')
  }

  const handleOpenExport = () => {
    if (busyRef.current) return
    setExportPassword('')
    setPicked(null)
    setPanel(panel === 'export' ? 'none' : 'export')
  }

  const handleExportConfirm = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busyRef.current) return
    setBusyState(true)
    try {
      const res = await api.exportConfigBackupDialog(exportPassword)
      if (!mountedRef.current) return
      if (res.cancelled) return
      reset()
      onToast(`已导出 ${res.serverCount} 台主机 · ${res.keyCount} 个密钥`)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      setBusyState(false)
    }
  }

  const handlePickImport = async () => {
    if (busyRef.current) return
    setBusyState(true)
    try {
      const res = await api.pickConfigBackupDialog()
      if (!mountedRef.current) return
      if (res.cancelled || !res.filePath || !res.inspect) return
      setPicked(res)
      setImportMode('merge')
      setImportPassword('')
      setPanel('import')
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      setBusyState(false)
    }
  }

  const handleImportConfirm = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busyRef.current || !picked?.filePath) return
    if (picked.inspect?.encrypted && !importPassword) {
      onToast('请输入备份密码', 'error')
      return
    }
    setBusyState(true)
    try {
      const sum = await api.importConfigBackupFromPath(picked.filePath, importPassword, importMode)
      if (!mountedRef.current) return
      reset()
      onImported()
      onToast(`导入完成：新增 ${sum.serversAdded} 主机 · ${sum.keysAdded} 密钥 · 更新 ${sum.serversUpdated} 主机`)
    } catch (err) {
      if (mountedRef.current) onToast(errMsg(err), 'error')
    } finally {
      setBusyState(false)
    }
  }

  const inspect = picked?.inspect

  return (
    <section className="space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <div className="text-xs font-semibold text-ag-text uppercase tracking-wider">
          数据导入导出
        </div>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            disabled={busy}
            onClick={handleOpenExport}
            className="ag-btn-secondary text-xs py-1 px-2.5"
          >
            <Download className="w-3.5 h-3.5" />
            导出配置
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handlePickImport()}
            className="ag-btn-secondary text-xs py-1 px-2.5"
          >
            <Upload className="w-3.5 h-3.5" />
            导入数据
          </button>
        </div>
      </div>

      {panel === 'export' && (
        <form onSubmit={(e) => void handleExportConfirm(e)} className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-2.5">
          <input
            type="password"
            disabled={busy}
            className="ag-input font-mono text-xs py-1.5 disabled:opacity-60"
            placeholder="备份密码（留空不加密）"
            value={exportPassword}
            onChange={(e) => setExportPassword(e.target.value)}
          />
          <div className="flex justify-end gap-2">
            <button type="button" disabled={busy} onClick={reset} className="ag-btn-ghost text-xs py-1 px-2.5">
              取消
            </button>
            <button type="submit" disabled={busy} className="ag-btn-primary text-xs py-1 px-3 flex items-center gap-1.5">
              {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              导出
            </button>
          </div>
        </form>
      )}

      {panel === 'import' && picked && inspect && (
        <form onSubmit={(e) => void handleImportConfirm(e)} className="rounded-xl bg-ag-input border border-ag-border p-3 space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-mono text-ag-text truncate">{picked.fileName}</span>
            <span className="shrink-0 text-ag-muted">
              {inspect.encrypted
                ? '已加密'
                : `${inspect.serverCount} 主机 · ${inspect.keyCount} 密钥 · ${inspect.tunnelCount} 隧道`}
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => setImportMode('merge')}
              className={`px-2.5 py-1 rounded-lg text-xs border transition ${
                importMode === 'merge'
                  ? 'bg-ag-accent/15 border-ag-accent text-ag-accent font-medium'
                  : 'border-ag-border text-ag-muted hover:text-ag-text'
              }`}
            >
              合并导入
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => setImportMode('overwrite')}
              className={`px-2.5 py-1 rounded-lg text-xs border transition ${
                importMode === 'overwrite'
                  ? 'bg-rose-500/15 border-rose-500/40 text-rose-500 font-medium'
                  : 'border-ag-border text-ag-muted hover:text-ag-text'
              }`}
            >
              覆盖导入
            </button>
          </div>
          {inspect.encrypted && (
            <input
              type="password"
              autoFocus
              disabled={busy}
              className="ag-input font-mono text-xs py-1.5 disabled:opacity-60"
              placeholder="输入备份密码"
              value={importPassword}
              onChange={(e) => setImportPassword(e.target.value)}
            />
          )}
          <div className="flex justify-end gap-2">
            <button type="button" disabled={busy} onClick={reset} className="ag-btn-ghost text-xs py-1 px-2.5">
              取消
            </button>
            <button type="submit" disabled={busy} className="ag-btn-primary text-xs py-1 px-3 flex items-center gap-1.5">
              {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              确认导入
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
