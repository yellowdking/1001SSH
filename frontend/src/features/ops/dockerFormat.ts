export type DockerDiffTone = 'amber' | 'cyan' | 'emerald' | 'neutral'

export interface DockerVersionDiff {
  label: string
  detail: string
  tone: DockerDiffTone
}

export function formatDockerDate(raw?: string): string {
  const s = (raw ?? '').trim()
  if (!s) return ''
  if (s.startsWith('0001-01-01')) return ''
  const isoMatch = s.match(/^(\d{4}-\d{2}-\d{2})/)
  if (isoMatch) {
    const parsed = Date.parse(s)
    if (!Number.isNaN(parsed) || /^\d{4}-\d{2}-\d{2}$/.test(s)) {
      return isoMatch[1]
    }
  }
  const ms = Date.parse(s)
  if (Number.isNaN(ms) || ms <= 0) return ''
  const d = new Date(ms)
  const y = d.getUTCFullYear()
  const m = String(d.getUTCMonth() + 1).padStart(2, '0')
  const day = String(d.getUTCDate()).padStart(2, '0')
  return `${y}-${m}-${day}`
}

export function formatDockerImageName(image?: string): string {
  const s = (image ?? '').trim()
  if (!s) return ''
  if (s.startsWith('sha256:')) {
    const hex = s.slice(7).trim()
    return hex ? `sha256:${hex.slice(0, 12)}` : s
  }
  if (/^[0-9a-f]{32,}$/i.test(s)) {
    return `sha256:${s.slice(0, 12)}`
  }
  const atIdx = s.indexOf('@sha256:')
  if (atIdx > 0) {
    const base = s.slice(0, atIdx)
    const lastSlash = base.lastIndexOf('/')
    const lastColon = base.lastIndexOf(':')
    if (lastColon > lastSlash) {
      return base
    }
    const hex = s.slice(atIdx + 8)
    return `${base}@sha256:${hex.slice(0, 12)}`
  }
  return s
}

export function formatDockerVersionDiff(params: {
  imageStale?: boolean
  localCreated?: string
  remoteCreated?: string
  hasUpdate?: boolean
  localTagNewer?: boolean
  checkError?: string
  checked?: boolean
}): DockerVersionDiff {
  const localDate = formatDockerDate(params.localCreated)
  const remoteDate = formatDockerDate(params.remoteCreated)

  if (params.hasUpdate) {
    let detail = '有新版本'
    if (localDate && remoteDate) {
      detail = `当前 ${localDate} → 最新 ${remoteDate}`
    } else if (remoteDate) {
      detail = `最新 ${remoteDate}`
    } else if (localDate) {
      detail = `当前 ${localDate}`
    }
    return { label: '可更新', detail, tone: 'amber' }
  }

  if (params.imageStale || params.localTagNewer) {
    let detail = '本地已有新镜像'
    if (localDate && remoteDate && localDate !== remoteDate) {
      detail = `当前 ${localDate} → 本地 ${remoteDate}`
    } else if (localDate) {
      detail = `当前 ${localDate}`
    }
    return { label: '待重建', detail, tone: 'cyan' }
  }

  if (params.checkError) {
    return {
      label: '未检查',
      detail: localDate ? `当前 ${localDate}` : '',
      tone: 'neutral',
    }
  }

  if (params.checked) {
    return {
      label: '最新',
      detail: remoteDate ? `最新 ${remoteDate}` : localDate ? `当前 ${localDate}` : '',
      tone: 'emerald',
    }
  }

  return {
    label: '',
    detail: localDate ? `当前 ${localDate}` : '',
    tone: 'neutral',
  }
}
