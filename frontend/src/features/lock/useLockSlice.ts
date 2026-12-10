import { useRef, useState } from 'react'
import type { VaultLockState, VaultSecurityInfo } from '../../types'

export function useLockSlice() {
  const [lockState, setLockState] = useState<VaultLockState | null>(null)
  const [securityInfo, setSecurityInfo] = useState<VaultSecurityInfo | null>(null)
  const [appVersion, setAppVersion] = useState('2.6.10')
  const lockedRef = useRef<boolean>(false)
  lockedRef.current = Boolean(lockState?.locked)
  return { lockState, setLockState, securityInfo, setSecurityInfo, appVersion, setAppVersion, lockedRef }
}