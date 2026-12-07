import type { MutableRefObject } from 'react'

export type Toast = (text: string, type?: 'info' | 'error') => void

export interface SliceContext {
  mountedRef: MutableRefObject<boolean>
  lockedRef: MutableRefObject<boolean>
  showToast: Toast
}