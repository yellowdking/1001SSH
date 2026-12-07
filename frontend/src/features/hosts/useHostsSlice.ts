import { useCallback, useState } from 'react'
import type { ServerView } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import type { SliceContext } from '../../shared/hooks/sliceContext'

export function useHostsSlice({ mountedRef, lockedRef, showToast }: SliceContext) {
  const [servers, setServers] = useState<ServerView[]>([])
  const reloadServers = useCallback(async () => {
    try {
      const list = await api.listServers()
      if (!mountedRef.current || lockedRef.current) return
      setServers(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载服务器列表失败: ${errMsg(err)}`, 'error')
    }
  }, [mountedRef, lockedRef, showToast])
  const resetServers = useCallback(() => setServers([]), [])
  return { servers, setServers, reloadServers, resetServers }
}