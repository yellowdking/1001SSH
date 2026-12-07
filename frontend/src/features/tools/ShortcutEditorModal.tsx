import React, { useEffect, useRef, useState } from 'react'
import { BookmarkPlus, Loader2, X } from 'lucide-react'
import type { CommandShortcut } from '../../types'
import { insertTabIndent } from '../../shared/utils/errors'
import { ModalShell } from '../../shared/ModalShell'

interface Props {
  open: boolean
  initial: Partial<CommandShortcut> | null
  title: string
  onClose: () => void
  onSubmit: (sc: Partial<CommandShortcut>) => Promise<void>
}

export const ShortcutEditorModal: React.FC<Props> = ({ open, initial, title, onClose, onSubmit }) => {
  const [draft, setDraft] = useState<Partial<CommandShortcut>>({})
  const [saving, setSaving] = useState(false)
  const mountedRef = useRef(true)
  const savingRef = useRef(false)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      savingRef.current = false
    }
  }, [])

  useEffect(() => {
    if (open && initial) {
      setDraft(initial)
      savingRef.current = false
      setSaving(false)
    }
  }, [open, initial])

  if (!initial) return null

  const rawCommand = draft.command || ''
  const lineCount =
    rawCommand.trim() === ''
      ? 0
      : rawCommand
          .replace(/\r\n/g, '\n')
          .split('\n')
          .filter((l) => l.trim().length > 0).length

  const submitDraft = async () => {
    if (savingRef.current) return
    if (!(draft.name || '').trim() || !rawCommand.trim()) return
    savingRef.current = true
    setSaving(true)
    try {
      await onSubmit(draft)
    } finally {
      savingRef.current = false
      if (mountedRef.current) setSaving(false)
    }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    await submitDraft()
  }

  return (
    <ModalShell open={open} onClose={saving ? () => {} : onClose}>
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-2xl rounded-2xl bg-ag-panel border border-ag-borderStrong shadow-ag p-5 space-y-3.5 max-h-[90vh] flex flex-col"
      >
        <div className="flex items-center justify-between shrink-0">
          <h3 className="text-sm font-semibold text-ag-text flex items-center gap-2">
            <BookmarkPlus className="w-4 h-4 text-indigo-400" />
            {title}
          </h3>
          <button type="button" onClick={onClose} disabled={saving} aria-label="关闭快捷命令编辑器" className="p-1 text-ag-muted hover:text-ag-text disabled:opacity-50">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-3 shrink-0">
          <div>
            <label className="block text-xs text-ag-muted mb-1">快捷命令名称 *</label>
            <input
              required
              className="ag-input"
              placeholder="例如：一键部署与重启服务"
              value={draft.name || ''}
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </div>
          <div>
            <label className="block text-xs text-ag-muted mb-1">分类标签</label>
            <input
              className="ag-input"
              placeholder="例如：运维 / Docker / 部署"
              value={draft.category || ''}
              onChange={(e) => setDraft({ ...draft, category: e.target.value })}
            />
          </div>
        </div>

        <div className="flex-1 min-h-0 flex flex-col">
          <div className="flex items-center justify-between mb-1">
            <label className="text-xs text-ag-muted">命令脚本内容 *</label>
            <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-indigo-500/[0.12] text-indigo-300 border border-indigo-500/20">
              {lineCount} 行
            </span>
          </div>
          <textarea
            required
            rows={12}
            spellCheck={false}
            placeholder="cd /opt/app && docker compose up -d"
            className="ag-input font-mono text-xs leading-relaxed min-h-[220px] resize-y"
            value={rawCommand}
            onChange={(e) => setDraft({ ...draft, command: e.target.value })}
            onKeyDown={(e) => {
              if (e.nativeEvent.isComposing || e.keyCode === 229) return
              if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
                e.preventDefault()
                void submitDraft()
                return
              }
              insertTabIndent(e, rawCommand, (next) => setDraft((prev) => ({ ...prev, command: next })))
            }}
          />
        </div>

        <div className="shrink-0">
          <label className="block text-xs text-ag-muted mb-1">说明（可选）</label>
          <input
            className="ag-input"
            placeholder="可选"
            value={draft.description || ''}
            onChange={(e) => setDraft({ ...draft, description: e.target.value })}
          />
        </div>

        <div className="flex flex-wrap items-center gap-5 text-xs text-ag-muted shrink-0">
          <label className="flex items-center gap-1.5 cursor-pointer">
            <input
              type="checkbox"
              checked={!!draft.pinned}
              onChange={(e) => setDraft({ ...draft, pinned: e.target.checked })}
              className="accent-indigo-500"
            />
            置顶显示
          </label>
        </div>

        <div className="flex justify-end gap-2 pt-2 shrink-0">
          <button type="button" onClick={onClose} disabled={saving} className="ag-btn-ghost disabled:opacity-50">取消</button>
          <button type="submit" disabled={saving} className="ag-btn-primary">
            {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            {saving ? '保存中...' : '保存快捷命令'}
          </button>
        </div>
      </form>
    </ModalShell>
  )
}
