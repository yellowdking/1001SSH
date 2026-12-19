import React from 'react'
import {
  Bookmark,
  History,
  KeyRound,
  Lock,
  Minimize2,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Server,
  Settings,
  TerminalSquare,
  Waypoints,
} from 'lucide-react'
import type { SidebarTab } from '../features/hosts/Sidebar'
import { isMacPlatform } from './utils/errors'
import { BrandIcon } from './BrandIcon'

interface Props {
  activeNav: SidebarTab
  collapsed: boolean
  runningTunnelCount?: number
  hasLockPassword?: boolean
  onSelectNav: (tab: SidebarTab) => void
  onToggleCollapse: () => void
  onOpenTunnels: () => void
  onOpenBatch: () => void
  onOpenSync: () => void
  onOpenSettings: () => void
  onLockApp?: () => void
  onMinimizeToTray?: () => void
}

export const SidebarRail: React.FC<Props> = ({
  activeNav,
  collapsed,
  runningTunnelCount = 0,
  hasLockPassword = false,
  onSelectNav,
  onToggleCollapse,
  onOpenTunnels,
  onOpenBatch,
  onOpenSync,
  onOpenSettings,
  onLockApp,
  onMinimizeToTray,
}) => {
  const isMac = isMacPlatform()
  const navItems: { id: SidebarTab; icon: React.ReactNode; label: string }[] = [
    { id: 'servers', icon: <Server className="w-[18px] h-[18px]" />, label: '服务器列表' },
    { id: 'keys', icon: <KeyRound className="w-[18px] h-[18px]" />, label: 'SSH 密钥库' },
    { id: 'shortcuts', icon: <Bookmark className="w-[18px] h-[18px]" />, label: '快捷命令' },
    { id: 'history', icon: <History className="w-[18px] h-[18px]" />, label: '命令历史' },
  ]

  return (
    <div className="w-12 shrink-0 bg-ag-sidebar border-r border-ag-border flex flex-col items-center py-3 justify-between">
      <div className="flex flex-col items-center gap-1.5 w-full">
        <div className="w-8 h-8 rounded-lg flex items-center justify-center mb-2">
          <BrandIcon className="w-7 h-7" showTile />
        </div>
        <button
          onClick={onToggleCollapse}
          title={collapsed ? '展开侧边栏' : '折叠侧边栏'}
          className="w-9 h-9 rounded-lg flex items-center justify-center text-ag-muted hover:text-indigo-300 hover:bg-ag-hover/70 transition mb-1"
        >
          {collapsed ? <PanelLeftOpen className="w-[17px] h-[17px]" /> : <PanelLeftClose className="w-[17px] h-[17px]" />}
        </button>
        {navItems.map((item) => {
          const active = activeNav === item.id
          return (
            <button
              key={item.id}
              onClick={() => onSelectNav(item.id)}
              title={item.label}
              className={`relative w-9 h-9 rounded-lg flex items-center justify-center transition ${
                active ? 'bg-indigo-500/[0.18] text-indigo-300' : 'text-ag-muted hover:text-ag-text hover:bg-ag-hover/70'
              }`}
            >
              {active && <span className="absolute -left-1.5 top-2 bottom-2 w-[3px] rounded-r-full bg-indigo-400" />}
              {item.icon}
            </button>
          )
        })}
      </div>

      <div className="flex flex-col items-center gap-1.5">
        <button
          onClick={onOpenTunnels}
          title={runningTunnelCount > 0 ? `隧道 (${runningTunnelCount})` : '隧道'}
          className={`relative w-9 h-9 rounded-lg flex items-center justify-center transition ${
            runningTunnelCount > 0
              ? 'bg-emerald-500/15 text-emerald-300 hover:bg-emerald-500/25'
              : 'text-ag-muted hover:text-indigo-300 hover:bg-indigo-500/15'
          }`}
        >
          <Waypoints className="w-[17px] h-[17px]" />
          {runningTunnelCount > 0 && (
            <span className="absolute -top-0.5 -right-0.5 min-w-[14px] h-[14px] px-0.5 rounded-full bg-emerald-500 text-white text-[9px] font-bold flex items-center justify-center leading-none">
              {runningTunnelCount}
            </span>
          )}
        </button>
        <button
          onClick={onOpenBatch}
          title="批量执行"
          className="w-9 h-9 rounded-lg flex items-center justify-center text-ag-muted hover:text-violet-300 hover:bg-violet-500/15 transition"
        >
          <TerminalSquare className="w-[17px] h-[17px]" />
        </button>
        <button
          onClick={onOpenSync}
          title="多端同步"
          className="w-9 h-9 rounded-lg flex items-center justify-center text-cyan-300/85 hover:text-cyan-200 hover:bg-cyan-500/15 transition"
        >
          <RefreshCw className="w-[17px] h-[17px]" />
        </button>
        {hasLockPassword && onLockApp && (
          <button
            onClick={onLockApp}
            title="立即锁定"
            className="w-9 h-9 rounded-lg flex items-center justify-center text-amber-300/85 hover:text-amber-200 hover:bg-amber-500/15 transition"
          >
            <Lock className="w-[17px] h-[17px]" />
          </button>
        )}
        {!isMac && onMinimizeToTray && (
          <button
            onClick={onMinimizeToTray}
            title="最小化到菜单栏"
            className="w-9 h-9 rounded-lg flex items-center justify-center text-ag-muted hover:text-ag-text hover:bg-ag-hover/70 transition"
          >
            <Minimize2 className="w-[17px] h-[17px]" />
          </button>
        )}
        <button
          onClick={onOpenSettings}
          title="设置"
          className="w-9 h-9 rounded-lg flex items-center justify-center text-ag-muted hover:text-ag-text hover:bg-ag-hover/70 transition"
        >
          <Settings className="w-[18px] h-[18px]" />
        </button>
      </div>
    </div>
  )
}
