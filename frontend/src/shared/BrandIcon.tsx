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
          <linearGradient id="brandJadeIceTile" x1="0" y1="0" x2="100" y2="100" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#D7E1E3" />
            <stop offset="100%" stopColor="#BCCAD0" />
          </linearGradient>
        </defs>
        <rect x="2" y="2" width="96" height="96" rx="20" fill="url(#brandJadeIceTile)" />
      </>
    )}
    <path
      d="M 27,15 C 42,11 58,19 74,15 C 84,13 89,20 87,31 C 84,46 90,59 86,73 C 84,83 77,88 66,86 C 52,83 39,89 25,85 C 15,83 11,76 13,65 C 16,51 10,38 14,26 C 16,18 20,16 27,15 Z"
      fill="#E1E9EB"
      fillOpacity="0.88"
      stroke="#1A6E72"
      strokeWidth="8.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M 31,39 Q 41,45 48,51 Q 40,57 31,64"
      stroke="#132024"
      strokeWidth="8.5"
      strokeLinecap="round"
      strokeLinejoin="round"
    />
    <path
      d="M 54,64 Q 62,62.5 70,64.5"
      stroke="#1A6E72"
      strokeWidth="8.5"
      strokeLinecap="round"
    />
  </svg>
)
