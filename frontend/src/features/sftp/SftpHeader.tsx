import React from 'react'
import { ArrowUp, Eye, EyeOff, Folder, FolderPlus, Home, PanelBottom, PanelRight, RefreshCw, Terminal, Upload, X } from 'lucide-react'
import type { SftpDock } from '../../shared/hooks/useLayoutState'

interface Props {
  dock?: SftpDock
  sftpReady: boolean
  loading: boolean
  currentPath: string
  pathInput: string
  showHidden: boolean
  onPathInputChange: (v: string) => void
  onPathInputFocusChange?: (focused: boolean) => void
  onSubmitPath: () => void
  onGoHome: () => void
  onGoUp: () => void
  onUpload: () => void
  onMkdir: () => void
  onToggleHidden: () => void
  onRefresh: () => void
  onCdInTerminal: () => void
  onToggleDock?: () => void
  onClose?: () => void
}

export const SftpHeader: React.FC<Props> = React.memo(({
  dock = 'right',
  sftpReady,
  loading,
  currentPath,
  pathInput,
  showHidden,
  onPathInputChange,
  onPathInputFocusChange,
  onSubmitPath,
  onGoHome,
  onGoUp,
  onUpload,
  onMkdir,
  onToggleHidden,
  onRefresh,
  onCdInTerminal,
  onToggleDock,
  onClose,
}) => {
  const dockBtn = onToggleDock && (
    <button
      onClick={onToggleDock}
      title={dock === 'bottom' ? '右侧停靠' : '底部停靠'}
      aria-label={dock === 'bottom' ? '右侧停靠' : '底部停靠'}
      className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0"
    >
      {dock === 'bottom' ? <PanelRight className="w-3.5 h-3.5" /> : <PanelBottom className="w-3.5 h-3.5" />}
    </button>
  )

  const closeBtn = onClose && (
    <button
      onClick={onClose}
      title="收起 SFTP"
      aria-label="收起 SFTP"
      className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0"
    >
      <X className="w-3.5 h-3.5" />
    </button>
  )

  if (dock === 'bottom') {
    return (
      <div className="h-9 px-2.5 border-b border-ag-border bg-ag-sidebar flex items-center gap-1.5 min-w-0 shrink-0">
        <div className="flex items-center gap-1.5 text-xs font-medium text-ag-text shrink-0 pr-1">
          <Folder className="w-3.5 h-3.5 text-ag-accent shrink-0" />
          <span>SFTP</span>
          {sftpReady && <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" title="就绪" />}
        </div>
        <span className="w-px h-3.5 bg-ag-border shrink-0" aria-hidden="true" />
        <button onClick={onGoHome} disabled={!sftpReady} title="主目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-35 shrink-0">
          <Home className="w-3.5 h-3.5" />
        </button>
        <button onClick={onGoUp} disabled={!sftpReady || currentPath === '/'} title="上级目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-35 shrink-0">
          <ArrowUp className="w-3.5 h-3.5" />
        </button>
        <form className="flex-1 min-w-[120px]" onSubmit={(e) => { e.preventDefault(); onSubmitPath() }}>
          <input
            value={pathInput}
            onChange={(e) => onPathInputChange(e.target.value)}
            onFocus={() => onPathInputFocusChange?.(true)}
            onBlur={() => onPathInputFocusChange?.(false)}
            className="w-full rounded-md bg-ag-input border border-ag-border px-2 py-1 text-xs font-mono text-ag-text focus:outline-none focus:border-ag-accent/70"
          />
        </form>
        <button onClick={onCdInTerminal} disabled={!sftpReady} title="在终端 cd 到此目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-35 shrink-0">
          <Terminal className="w-3.5 h-3.5" />
        </button>
        <span className="w-px h-3.5 bg-ag-border shrink-0" aria-hidden="true" />
        <button onClick={onUpload} disabled={!sftpReady} className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-accent/15 hover:bg-ag-accent/25 text-ag-accent border border-ag-accent/30 text-[11px] font-medium transition disabled:opacity-40 shrink-0">
          <Upload className="w-3 h-3" />上传
        </button>
        <button onClick={onMkdir} disabled={!sftpReady} title="新建文件夹" className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 shrink-0">
          <FolderPlus className="w-3.5 h-3.5" />
        </button>
        <button onClick={onToggleHidden} title={showHidden ? '隐藏点文件' : '显示隐藏文件'} className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0">
          {showHidden ? <Eye className="w-3.5 h-3.5 text-ag-accent" /> : <EyeOff className="w-3.5 h-3.5" />}
        </button>
        <button onClick={onRefresh} disabled={!sftpReady} title="刷新" className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40 shrink-0">
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
        </button>
        <span className="w-px h-3.5 bg-ag-border shrink-0" aria-hidden="true" />
        {dockBtn}
        {closeBtn}
      </div>
    )
  }

  return (
    <>
      <div className="h-9 px-2.5 border-b border-ag-border bg-ag-sidebar flex items-center justify-between gap-1.5 min-w-0">
        <div className="flex items-center gap-1.5 text-xs font-medium text-ag-text shrink-0">
          <Folder className="w-3.5 h-3.5 text-ag-accent shrink-0" />
          <span>SFTP</span>
          {sftpReady && <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" title="就绪" />}
        </div>
        <div className="flex items-center gap-0.5 shrink-0">
          <button onClick={onUpload} disabled={!sftpReady} className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-ag-accent/15 hover:bg-ag-accent/25 text-ag-accent border border-ag-accent/30 text-[11px] font-medium transition disabled:opacity-40">
            <Upload className="w-3 h-3" />上传
          </button>
          <button onClick={onMkdir} disabled={!sftpReady} title="新建文件夹" className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40"><FolderPlus className="w-3.5 h-3.5" /></button>
          <button onClick={onToggleHidden} title={showHidden ? '隐藏点文件' : '显示隐藏文件'} className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text">
            {showHidden ? <Eye className="w-3.5 h-3.5 text-ag-accent" /> : <EyeOff className="w-3.5 h-3.5" />}
          </button>
          <button onClick={onRefresh} disabled={!sftpReady} title="刷新" className="p-1.5 rounded-md hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-40">
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
          {dockBtn}
          {closeBtn}
        </div>
      </div>

      <div className="p-2 border-b border-ag-border flex items-center gap-1 bg-ag-sidebar/90 min-w-0">
        <button onClick={onGoHome} disabled={!sftpReady} title="主目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0"><Home className="w-3.5 h-3.5" /></button>
        <button onClick={onGoUp} disabled={!sftpReady || currentPath === '/'} title="上级目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text disabled:opacity-35 shrink-0"><ArrowUp className="w-3.5 h-3.5" /></button>
        <form className="flex-1 min-w-0" onSubmit={(e) => { e.preventDefault(); onSubmitPath() }}>
          <input
            value={pathInput}
            onChange={(e) => onPathInputChange(e.target.value)}
            onFocus={() => onPathInputFocusChange?.(true)}
            onBlur={() => onPathInputFocusChange?.(false)}
            className="w-full rounded-md bg-ag-input border border-ag-border px-2 py-1 text-xs font-mono text-ag-text focus:outline-none focus:border-ag-accent/70"
          />
        </form>
        <button onClick={onCdInTerminal} disabled={!sftpReady} title="在终端 cd 到此目录" className="p-1.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text shrink-0"><Terminal className="w-3.5 h-3.5" /></button>
      </div>
    </>
  )
})
