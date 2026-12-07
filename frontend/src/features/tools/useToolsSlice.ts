import { useCallback, useEffect, useState } from 'react'
import type { CommandRecord, CommandShortcut } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import type { SliceContext } from '../../shared/hooks/sliceContext'

export function useToolsSlice({ mountedRef, lockedRef, showToast }: SliceContext) {
  const [shortcuts, setShortcuts] = useState<CommandShortcut[]>([])
  const [history, setHistory] = useState<CommandRecord[]>([])

  const reloadShortcuts = useCallback(async () => {
    try {
      const list = await api.listShortcuts()
      if (!mountedRef.current || lockedRef.current) return
      setShortcuts(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载快捷命令失败: ${errMsg(err)}`, 'error')
    }
  }, [mountedRef, lockedRef, showToast])

  const reloadHistory = useCallback(async () => {
    try {
      const list = await api.listCommandHistory('', 400)
      if (!mountedRef.current || lockedRef.current) return
      setHistory(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载命令历史失败: ${errMsg(err)}`, 'error')
    }
  }, [mountedRef, lockedRef, showToast])

  const resetTools = useCallback(() => {
    setShortcuts([])
    setHistory([])
  }, [])

  useEffect(() => {
    return api.onEvent<CommandRecord>('command:recorded', (rec) => {
      if (lockedRef.current) return
      setHistory((prev) => [rec, ...prev].slice(0, 500))
    })
  }, [lockedRef])

  return { shortcuts, setShortcuts, history, setHistory, reloadShortcuts, reloadHistory, resetTools }
}