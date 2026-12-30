import React from 'react'

interface BrandIconProps {
  className?: string
  showTile?: boolean
}

export const BrandIcon: React.FC<BrandIconProps> = ({ className = 'w-6 h-6', showTile = false }) => (
  <svg
    viewBox="0 0 100 100"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    {showTile && (
      <>
        <defs>
          <linearGradient id="brandIndigoTile" x1="0" y1="0" x2="100" y2="100" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#5B7CFA" />
            <stop offset="100%" stopColor="#3B5BDB" />
          </linearGradient>
        </defs>
        <rect x="2" y="2" width="96" height="96" rx="22" fill="url(#brandIndigoTile)" />
      </>
    )}
    <rect
      x="14"
      y="16"
      width="72"
      height="68"
      rx="16"
      fill={showTile ? '#0D1117' : 'none'}
      fillOpacity={showTile ? 0.24 : 0}
      stroke={showTile ? '#FFFFFF' : '#5B7CFA'}
      strokeOpacity={showTile ? 0.28 : 1}
      strokeWidth="6"
    />
    <path
      d="M 32,39 L 47,50 L 32,61"
      stroke={showTile ? '#F8FAFC' : '#5B7CFA'}
      strokeWidth="8"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M 54,62 L 70,62"
      stroke={showTile ? '#93C5FD' : '#3B82F6'}
      strokeWidth="8"
      strokeLinecap="round"
    />
  </svg>
)
