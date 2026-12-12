import { describe, expect, it } from 'vitest'
import { formatDockerDate, formatDockerImageName, formatDockerVersionDiff } from './dockerFormat'

describe('dockerFormat helpers', () => {
  it('formats RFC3339 and zero dates into YYYY-MM-DD', () => {
    expect(formatDockerDate('2026-10-15T14:22:10Z')).toBe('2026-10-15')
    expect(formatDockerDate('2026-12-10 08:00:00 +0000 UTC')).toBe('2026-12-10')
    expect(formatDockerDate('0001-01-01T00:00:00Z')).toBe('')
    expect(formatDockerDate('')).toBe('')
  })

  it('shortens raw sha256 image digests while preserving readable repo:tag', () => {
    expect(
      formatDockerImageName('sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23abcdef123456')
    ).toBe('sha256:6b906b29aee0')
    expect(formatDockerImageName('6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23')).toBe(
      'sha256:6b906b29aee0'
    )
    expect(formatDockerImageName('jc21/nginx-proxy-manager:latest')).toBe('jc21/nginx-proxy-manager:latest')
    expect(
      formatDockerImageName('nginx:latest@sha256:6b906b29aee05da90feb85cd2bb1e4473df2d6b4498fd8a23')
    ).toBe('nginx:latest')
  })

  it('formats version diffs for updatable, stale, and up-to-date images', () => {
    expect(
      formatDockerVersionDiff({
        hasUpdate: true,
        localCreated: '2026-10-15T00:00:00Z',
        remoteCreated: '2026-12-10T00:00:00Z',
        checked: true,
      })
    ).toEqual({
      label: '可更新',
      detail: '当前 2026-10-15 → 最新 2026-12-10',
      tone: 'amber',
    })

    expect(
      formatDockerVersionDiff({
        imageStale: true,
        localTagNewer: true,
        localCreated: '2026-10-15T00:00:00Z',
        checked: true,
      })
    ).toEqual({
      label: '待重建',
      detail: '当前 2026-10-15',
      tone: 'cyan',
    })

    expect(
      formatDockerVersionDiff({
        hasUpdate: false,
        remoteCreated: '2026-12-10T00:00:00Z',
        checked: true,
      })
    ).toEqual({
      label: '最新',
      detail: '最新 2026-12-10',
      tone: 'emerald',
    })
  })
})
