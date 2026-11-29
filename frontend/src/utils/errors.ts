import type React from 'react'

export function errMsg(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err)
  return msg.replace(/^Error:\s*/i, '')
}

export function isMacPlatform(ua?: string): boolean {
  const source =
    ua ??
    (typeof navigator !== 'undefined'
      ? `${navigator.platform || ''} ${navigator.userAgent || ''}`
      : '')
  return /Mac|Macintosh|MacIntel|MacPPC|Mac68K/i.test(source) && !/iPhone|iPad|iPod/i.test(source)
}

async function tryRuntimeSetClipboard(text: string): Promise<boolean> {
  const rt = typeof window !== 'undefined' ? window.runtime : undefined
  if (typeof rt?.ClipboardSetText !== 'function') return false
  try {
    const ok = await rt.ClipboardSetText(text)
    return ok !== false
  } catch {
    return false
  }
}

async function tryNavigatorSetClipboard(text: string): Promise<boolean> {
  if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) return false
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

export async function copyToClipboard(text: string): Promise<boolean> {
  if (isMacPlatform()) {
    return (await tryRuntimeSetClipboard(text)) || (await tryNavigatorSetClipboard(text))
  }
  return (await tryNavigatorSetClipboard(text)) || (await tryRuntimeSetClipboard(text))
}

async function tryRuntimeGetClipboard(): Promise<string | null> {
  const rt = typeof window !== 'undefined' ? window.runtime : undefined
  if (typeof rt?.ClipboardGetText !== 'function') return null
  try {
    const text = await rt.ClipboardGetText()
    return typeof text === 'string' ? text : null
  } catch {
    return null
  }
}

async function tryNavigatorGetClipboard(): Promise<string | null> {
  if (typeof navigator === 'undefined' || !navigator.clipboard?.readText) return null
  try {
    const text = await navigator.clipboard.readText()
    return typeof text === 'string' ? text : null
  } catch {
    return null
  }
}

export async function readFromClipboard(): Promise<string | null> {
  if (isMacPlatform()) {
    const rtText = await tryRuntimeGetClipboard()
    if (rtText !== null) return rtText
    return tryNavigatorGetClipboard()
  }
  const navText = await tryNavigatorGetClipboard()
  if (navText !== null) return navText
  return tryRuntimeGetClipboard()
}

export function isAllowedExternalUrl(uri: string): boolean {
  try {
    const parsed = new URL(uri)
    return parsed.protocol === 'http:' || parsed.protocol === 'https:'
  } catch {
    return false
  }
}

export function insertTabIndent(
  e: React.KeyboardEvent<HTMLTextAreaElement>,
  value: string,
  setValue: (next: string) => void
): boolean {
  if (e.nativeEvent.isComposing || e.keyCode === 229) return false
  if (e.key !== 'Tab' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey) return false
  e.preventDefault()
  const target = e.currentTarget
  const start = target.selectionStart
  const end = target.selectionEnd
  setValue(value.slice(0, start) + '  ' + value.slice(end))
  requestAnimationFrame(() => {
    target.selectionStart = target.selectionEnd = start + 2
  })
  return true
}
