import React, { useId } from 'react'

interface BrandIconProps {
  className?: string
  showTile?: boolean
}

export const BrandIcon: React.FC<BrandIconProps> = ({ className = 'w-6 h-6', showTile = false }) => {
  const uid = useId().replace(/:/g, '')
  const baseId = `bi-base-${uid}`
  const bloomId = `bi-bloom-${uid}`
  const bounceId = `bi-bounce-${uid}`
  const rimId = `bi-rim-${uid}`
  const bevelId = `bi-bevel-${uid}`
  const chevId = `bi-chev-${uid}`
  const glowId = `bi-glow-${uid}`

  return (
    <svg
      viewBox="0 0 100 100"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={baseId} x1="0" y1="0" x2="100" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#1E408C" />
          <stop offset="50%" stopColor="#122452" />
          <stop offset="100%" stopColor="#091124" />
        </linearGradient>
        <radialGradient id={bloomId} cx="26%" cy="20%" r="54%">
          <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.34" />
          <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
        </radialGradient>
        <radialGradient id={bounceId} cx="80%" cy="82%" r="48%">
          <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#3B82F6" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={rimId} x1="0" y1="0" x2="100" y2="100" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#93C5FD" stopOpacity="0.42" />
          <stop offset="100%" stopColor="#1E3A8A" stopOpacity="0.16" />
        </linearGradient>
        <linearGradient id={bevelId} x1="50" y1="19" x2="50" y2="81" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#60A5FA" stopOpacity="0.34" />
          <stop offset="100%" stopColor="#1E3A8A" stopOpacity="0.12" />
        </linearGradient>
        <linearGradient id={chevId} x1="30" y1="36" x2="30" y2="64" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#F4F8FC" />
          <stop offset="100%" stopColor="#CBD5E1" />
        </linearGradient>
        <radialGradient id={glowId} cx="62%" cy="61%" r="22%">
          <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.36" />
          <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
        </radialGradient>
      </defs>

      {showTile && (
        <>
          <rect x="2" y="2" width="96" height="96" rx="20" fill={`url(#${baseId})`} />
          <rect x="2" y="2" width="96" height="96" rx="20" fill={`url(#${bloomId})`} />
          <rect x="2" y="2" width="96" height="96" rx="20" fill={`url(#${bounceId})`} />
          <rect x="2.8" y="2.8" width="94.4" height="94.4" rx="19.2" stroke={`url(#${rimId})`} strokeWidth="1.6" />
        </>
      )}

      <rect
        x="16"
        y="19"
        width="68"
        height="62"
        rx="14"
        fill={showTile ? '#060B16' : 'none'}
        fillOpacity={showTile ? 0.66 : 0}
        stroke={showTile ? `url(#${bevelId})` : '#3B82F6'}
        strokeOpacity={showTile ? 1 : 0.75}
        strokeWidth={showTile ? 1.8 : 5}
      />

      {showTile && <circle cx="62" cy="61" r="20" fill={`url(#${glowId})`} />}

      {showTile && (
        <path
          d="M 30,41 L 46,52 L 30,63"
          stroke="#030712"
          strokeOpacity="0.45"
          strokeWidth="9.2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}

      <path
        d="M 30,39 L 46,50 L 30,61"
        stroke={showTile ? `url(#${chevId})` : '#3B82F6'}
        strokeWidth="8.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
      <path
        d="M 54,61 L 70,61"
        stroke="#38BDF8"
        strokeWidth="8.4"
        strokeLinecap="round"
      />
    </svg>
  )
}
