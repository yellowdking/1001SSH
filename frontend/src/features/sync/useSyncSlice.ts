import { useCallback, useState } from 'react'

export function useSyncSlice() {
  const [syncOpen, setSyncOpen] = useState(false)
  const openSync = useCallback(() => setSyncOpen(true), [])
  const closeSync = useCallback(() => setSyncOpen(false), [])
  return { syncOpen, openSync, closeSync }
}