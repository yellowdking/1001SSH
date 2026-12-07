import { useCallback, useState } from 'react'

export function useSftpSlice() {
  const [sftpOpenBySession, setSftpOpenBySession] = useState<Record<string, boolean>>({})
  const resetSftp = useCallback(() => setSftpOpenBySession({}), [])
  return { sftpOpenBySession, setSftpOpenBySession, resetSftp }
}