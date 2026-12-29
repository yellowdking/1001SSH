import React from 'react'
import { Server } from 'lucide-react'

const OS_LABELS: Record<string, string> = {
  ubuntu: 'Ubuntu',
  debian: 'Debian',
  centos: 'CentOS',
  rocky: 'Rocky Linux',
  alma: 'AlmaLinux',
  alpine: 'Alpine',
  fedora: 'Fedora',
  arch: 'Arch Linux',
  openwrt: 'OpenWrt',
  macos: 'macOS',
  freebsd: 'FreeBSD',
  windows: 'Windows',
  linux: 'Linux',
}

export function formatOsDisplayName(osId?: string): string {
  return osId ? OS_LABELS[osId.toLowerCase()] || '' : ''
}

export const OsIcon: React.FC<{ osId?: string; className?: string }> = React.memo(({ osId, className = 'w-4 h-4' }) => {
  const id = (osId || '').toLowerCase()
  const label = OS_LABELS[id]
  const wrap = (children: React.ReactNode) => (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" className={className} aria-label={label || undefined} aria-hidden={!label}>
      {children}
    </svg>
  )
  switch (id) {
    case 'ubuntu':
      return wrap(<><circle cx="8" cy="8" r="4.4" /><circle cx="8" cy="2.6" r="1.1" fill="currentColor" stroke="none" /><circle cx="3.3" cy="10.7" r="1.1" fill="currentColor" stroke="none" /><circle cx="12.7" cy="10.7" r="1.1" fill="currentColor" stroke="none" /></>)
    case 'debian':
      return wrap(<path d="M9.6 6.4a1.6 1.6 0 1 0-1.9 2.5c1.5.7 3.1-.4 3.1-2.2 0-2.5-2.1-4.2-4.6-3.9-2.8.3-4.6 3-4.1 6 .4 2.5 2.4 4.5 5 5" />)
    case 'centos':
    case 'rocky':
    case 'alma':
      return wrap(<><polygon points="8,2 13.5,5.2 13.5,10.8 8,14 2.5,10.8 2.5,5.2" /><path d="M8 2v12" strokeOpacity="0.45" /></>)
    case 'alpine':
      return wrap(<path d="M2 12L6.8 4.5L10.5 10.5L12 8.2L14 12H2Z" />)
    case 'fedora':
      return wrap(<><rect x="2.5" y="2.5" width="11" height="11" rx="3.2" /><path d="M8.5 11.5v-6M6.5 8.3h4.3" /></>)
    case 'arch':
      return wrap(<path d="M8 2.2L13.2 13.5 8 11.4 2.8 13.5Z" />)
    case 'openwrt':
      return wrap(<><path d="M3.2 6.8a6.8 6.8 0 0 1 9.6 0M5.2 9a4 4 0 0 1 5.6 0" /><circle cx="8" cy="11.8" r="1.2" fill="currentColor" stroke="none" /></>)
    case 'macos':
      return wrap(<><circle cx="8" cy="9.2" r="4.3" /><path d="M8 4.5L10 2.2" /></>)
    case 'freebsd':
      return wrap(<><circle cx="8" cy="8.8" r="4.3" /><path d="M4.5 5.8L3 2.8M11.5 5.8L13 2.8" /></>)
    case 'windows':
      return wrap(<><rect x="2.5" y="2.8" width="4.6" height="4.6" rx="0.5" /><rect x="8.9" y="2.8" width="4.6" height="4.6" rx="0.5" /><rect x="2.5" y="8.8" width="4.6" height="4.6" rx="0.5" /><rect x="8.9" y="8.8" width="4.6" height="4.6" rx="0.5" /></>)
    case 'linux':
      return wrap(<><ellipse cx="8" cy="7.8" rx="3.8" ry="5.4" /><circle cx="6.7" cy="6" r="0.7" fill="currentColor" stroke="none" /><circle cx="9.3" cy="6" r="0.7" fill="currentColor" stroke="none" /><path d="M6.8 8.2h2.4" /></>)
    default:
      return <Server className={className} aria-hidden="true" />
  }
})
