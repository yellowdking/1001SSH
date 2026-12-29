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
  opensuse: 'openSUSE',
  kali: 'Kali Linux',
  raspbian: 'Raspberry Pi OS',
  synology: 'Synology',
  macos: 'macOS',
  freebsd: 'FreeBSD',
  openbsd: 'OpenBSD',
  windows: 'Windows',
  linux: 'Linux',
}

export function formatOsDisplayName(osId?: string): string {
  if (!osId) return ''
  return OS_LABELS[osId.toLowerCase()] || ''
}

interface OsIconProps {
  osId?: string
  className?: string
}

/** Minimalist monochrome vector icons for detected host operating systems. */
export const OsIcon: React.FC<OsIconProps> = React.memo(({ osId, className = 'w-4 h-4' }) => {
  const id = (osId || '').toLowerCase()
  const label = OS_LABELS[id]

  const wrap = (children: React.ReactNode) => (
    <svg
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.4"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-label={label || undefined}
      aria-hidden={!label}
    >
      {children}
    </svg>
  )

  switch (id) {
    case 'ubuntu':
      return wrap(
        <>
          <circle cx="8" cy="8" r="4.4" />
          <circle cx="8" cy="2.6" r="1.1" fill="currentColor" stroke="none" />
          <circle cx="3.3" cy="10.7" r="1.1" fill="currentColor" stroke="none" />
          <circle cx="12.7" cy="10.7" r="1.1" fill="currentColor" stroke="none" />
        </>
      )
    case 'debian':
      return wrap(
        <path d="M9.6 6.4a1.6 1.6 0 1 0-1.9 2.5c1.5.7 3.1-.4 3.1-2.2 0-2.5-2.1-4.2-4.6-3.9-2.8.3-4.6 3-4.1 6 .4 2.5 2.4 4.5 5 5" />
      )
    case 'centos':
    case 'rocky':
    case 'alma':
      return wrap(
        <>
          <polygon points="8,2 13.5,5.2 13.5,10.8 8,14 2.5,10.8 2.5,5.2" />
          <path d="M8 2v12M2.5 5.2l11 5.6M13.5 5.2l-11 5.6" strokeOpacity="0.45" />
        </>
      )
    case 'alpine':
      return wrap(
        <>
          <path d="M2 12L6.8 4.5L10.5 10.5L12 8.2L14 12H2Z" />
        </>
      )
    case 'fedora':
      return wrap(
        <>
          <rect x="2.5" y="2.5" width="11" height="11" rx="3.2" />
          <path d="M8.8 11.5V6.6a1.6 1.6 0 0 1 1.6-1.6h.8M6.5 8.5h4.2" />
        </>
      )
    case 'arch':
      return wrap(
        <>
          <path d="M8 2.2L13.2 13.5C11.4 12.2 9.9 11.7 8 11.7c-1.9 0-3.4.5-5.2 1.8L8 2.2Z" />
        </>
      )
    case 'openwrt':
      return wrap(
        <>
          <path d="M3.2 6.8a6.8 6.8 0 0 1 9.6 0" />
          <path d="M5.2 9a4 4 0 0 1 5.6 0" />
          <circle cx="8" cy="11.8" r="1.2" fill="currentColor" stroke="none" />
        </>
      )
    case 'opensuse':
    case 'kali':
    case 'raspbian':
    case 'linux':
      return wrap(
        <>
          <path d="M8 2.2c-2.2 0-3.6 1.8-3.6 4.4 0 1.4-.9 2.4-1.2 3.8-.2.9.4 1.8 1.5 1.8h6.6c1.1 0 1.7-.9 1.5-1.8-.3-1.4-1.2-2.4-1.2-3.8 0-2.6-1.4-4.4-3.6-4.4Z" />
          <circle cx="6.7" cy="5.7" r="0.7" fill="currentColor" stroke="none" />
          <circle cx="9.3" cy="5.7" r="0.7" fill="currentColor" stroke="none" />
          <path d="M6.8 7.5c.8.5 1.6.5 2.4 0" />
        </>
      )
    case 'synology':
      return wrap(
        <>
          <rect x="2.5" y="3" width="11" height="10" rx="2" />
          <path d="M6 3v10M9 6.5h2M9 9.5h2" />
        </>
      )
    case 'macos':
      return wrap(
        <>
          <path d="M10.4 3.2c.6-.7 1-1.4 1-2-1 0-2 .6-2.5 1.3-.5.6-.9 1.4-.8 2.1 1 .1 1.8-.6 2.3-1.4Z" fill="currentColor" stroke="none" />
          <path d="M12.3 12.6c-.6.9-1.2 1.7-2.1 1.7-.9 0-1.2-.5-2.2-.5s-1.4.5-2.2.5c-.9 0-1.6-.9-2.2-1.8C2.4 10.6 2.1 7.6 3.5 6c.7-.8 1.7-1.2 2.7-1.2.9 0 1.6.5 2.1.5.5 0 1.4-.6 2.4-.5.9 0 1.7.4 2.2 1.1-1.9 1.1-1.6 3.7.3 4.5-.2.8-.5 1.5-.9 2.2Z" />
        </>
      )
    case 'freebsd':
    case 'openbsd':
      return wrap(
        <>
          <circle cx="8" cy="8.8" r="4.4" />
          <path d="M4.3 5.7L3.1 2.7L6.1 4.4M11.7 5.7L12.9 2.7L9.9 4.4" />
        </>
      )
    case 'windows':
      return wrap(
        <>
          <rect x="2.5" y="2.8" width="4.6" height="4.6" rx="0.5" />
          <rect x="8.9" y="2.8" width="4.6" height="4.6" rx="0.5" />
          <rect x="2.5" y="8.8" width="4.6" height="4.6" rx="0.5" />
          <rect x="8.9" y="8.8" width="4.6" height="4.6" rx="0.5" />
        </>
      )
    default:
      return <Server className={className} aria-hidden="true" />
  }
})
