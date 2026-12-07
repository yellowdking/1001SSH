import { useCallback, useState } from 'react'
import type { SSHKeyMeta } from '../../types'
import { api } from '../../wailsApi'
import { errMsg } from '../../shared/utils/errors'
import type { SliceContext } from '../../shared/hooks/sliceContext'

export function useKeysSlice({ mountedRef, lockedRef, showToast }: SliceContext) {
  const [sshKeys, setSshKeys] = useState<SSHKeyMeta[]>([])
  const reloadKeys = useCallback(async () => {
    try {
      const list = await api.listSSHKeys()
      if (!mountedRef.current || lockedRef.current) return
      setSshKeys(list || [])
    } catch (err) {
      if (mountedRef.current && !lockedRef.current) showToast(`加载密钥列表失败: ${errMsg(err)}`, 'error')
    }
  }, [mountedRef, lockedRef, showToast])
  const resetKeys = useCallback(() => setSshKeys([]), [])
  return { sshKeys, setSshKeys, reloadKeys, resetKeys }
}