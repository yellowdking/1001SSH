import { Download, Loader2, X } from 'lucide-react'
import type { DockerUpdateSummary } from '../../types'
import { formatDockerImageName, formatDockerVersionDiff } from '../ops/dockerFormat'

interface DockerUpdatePopupProps {
  summary: DockerUpdateSummary | null
  updatingImage?: string
  offsetTop?: boolean
  onUpdateImage?: (image: string, mode: 'direct' | 'proxy', composeDir?: string) => void
  onOpenContainers?: () => void
  onDismiss?: () => void
}

export function DockerUpdatePopup({
  summary,
  updatingImage = '',
  offsetTop = false,
  onUpdateImage,
  onOpenContainers,
  onDismiss,
}: DockerUpdatePopupProps) {
  if (!summary || !summary.dockerAvailable || summary.totalChecked <= 0) {
    return null
  }

  const posClass = offsetTop ? 'top-12 right-3' : 'top-2 right-3'
  const items = Array.isArray(summary.items) ? summary.items : []
  const outdatedItems = items.filter((it) => it.hasUpdate || it.localTagNewer)

  if (summary.updatableCount === 0 && outdatedItems.length === 0) {
    return (
      <div
        data-testid="docker-update-popup"
        className={`pointer-events-auto absolute ${posClass} z-30 rounded-xl bg-ag-panel/95 backdrop-blur-md border border-emerald-500/35 shadow-ag px-3 py-1.5 flex items-center gap-2 text-xs select-none`}
      >
        <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" />
        <span className="text-ag-text font-medium">全部镜像已是最新</span>
        <span className="text-ag-subtle text-[11px]">{summary.totalChecked} 个容器</span>
        {onOpenContainers && (
          <button
            type="button"
            onClick={onOpenContainers}
            className="px-1.5 py-0.5 rounded bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition"
          >
            容器
          </button>
        )}
        <button
          type="button"
          onClick={() => onDismiss?.()}
          aria-label="关闭镜像检查提示"
          className="p-0.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text transition"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      </div>
    )
  }

  const hasRemoteUpdate = outdatedItems.some((it) => it.hasUpdate)
  const titleText = hasRemoteUpdate
    ? `发现 ${outdatedItems.length} 个镜像可更新`
    : `发现 ${outdatedItems.length} 个容器待重建`
  const visibleItems = outdatedItems.slice(0, 4)
  const extraCount = Math.max(0, outdatedItems.length - visibleItems.length)

  return (
    <div
      data-testid="docker-update-popup"
      className={`pointer-events-auto absolute ${posClass} z-30 w-[370px] max-w-[calc(100%-1.5rem)] rounded-xl bg-ag-panel/95 backdrop-blur-md border border-amber-500/40 shadow-ag p-2.5 space-y-2 text-xs select-none`}
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" />
          <span className="font-semibold text-ag-text truncate">{titleText}</span>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {onOpenContainers && (
            <button
              type="button"
              onClick={onOpenContainers}
              className="px-2 py-0.5 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] transition"
            >
              容器
            </button>
          )}
          <button
            type="button"
            onClick={() => onDismiss?.()}
            aria-label="关闭镜像更新提示"
            className="p-0.5 rounded hover:bg-ag-hover text-ag-muted hover:text-ag-text transition"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div className="space-y-1.5">
        {visibleItems.map((it) => {
          const diff = formatDockerVersionDiff({
            localCreated: it.localCreated,
            remoteCreated: it.remoteCreated,
            hasUpdate: it.hasUpdate,
            localTagNewer: it.localTagNewer,
            checked: true,
          })
          const isUpdating =
            updatingImage === it.image ||
            (Boolean(it.composeDir) && updatingImage === `compose:${it.composeDir}`)
          const canUpdate = Boolean(it.image || it.composeDir)
          return (
            <div
              key={it.containerId || `${it.containerName}-${it.image}`}
              className="rounded-lg bg-ag-input/90 border border-ag-border px-2.5 py-1.5 flex items-center justify-between gap-2"
            >
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span
                    className="font-semibold text-ag-text shrink-0 max-w-[140px] truncate"
                    title={it.containerName}
                  >
                    {it.containerName}
                  </span>
                  <span className="text-[11px] font-mono text-ag-muted truncate" title={it.image}>
                    {formatDockerImageName(it.image)}
                  </span>
                </div>
                {diff.detail && (
                  <div className="text-[10px] font-mono text-ag-subtle truncate">{diff.detail}</div>
                )}
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <button
                  type="button"
                  disabled={Boolean(updatingImage) || !canUpdate}
                  onClick={() => onUpdateImage?.(it.image, 'direct', it.composeDir || '')}
                  className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md bg-ag-elevated hover:bg-ag-hover border border-ag-border text-ag-text text-[11px] font-medium shrink-0 transition disabled:opacity-45"
                >
                  {isUpdating ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <Download className="w-3 h-3" />
                  )}
                  直接
                </button>
                <button
                  type="button"
                  disabled={Boolean(updatingImage) || !canUpdate}
                  onClick={() => onUpdateImage?.(it.image, 'proxy', it.composeDir || '')}
                  className="inline-flex items-center gap-1 px-1.5 py-1 rounded-md bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-[11px] font-medium shrink-0 transition disabled:opacity-45"
                >
                  {isUpdating ? (
                    <Loader2 className="w-3 h-3 animate-spin" />
                  ) : (
                    <Download className="w-3 h-3" />
                  )}
                  代理
                </button>
              </div>
            </div>
          )
        })}
        {extraCount > 0 && (
          <div className="text-[11px] text-ag-subtle text-right">另有 {extraCount} 个容器</div>
        )}
      </div>
    </div>
  )
}
