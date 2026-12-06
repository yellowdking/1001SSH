import { describe, expect, it } from 'vitest'
import { createSyncFlowGuards, isActiveFlowState } from './useSyncFlow'

describe('useSyncFlow concurrency guards & flow state classification', () => {
  it('classifies active vs terminal sync flow states accurately', () => {
    expect(isActiveFlowState('waiting_peer')).toBe(true)
    expect(isActiveFlowState('awaiting_sas_input')).toBe(true)
    expect(isActiveFlowState('awaiting_sas_confirm')).toBe(true)
    expect(isActiveFlowState('transferring')).toBe(true)

    expect(isActiveFlowState('ready_preview')).toBe(false)
    expect(isActiveFlowState('completed')).toBe(false)
    expect(isActiveFlowState('error')).toBe(false)
    expect(isActiveFlowState('cancelled')).toBe(false)
    expect(isActiveFlowState(undefined)).toBe(false)
  })

  it('prevents synchronous double-start, double-SAS submission, and actions during cancel', () => {
    const g = createSyncFlowGuards()

    // Rapid double-start: second call before endStart() returns false
    expect(g.tryBeginStart()).toBe(true)
    expect(g.tryBeginStart()).toBe(false)
    g.endStart()
    expect(g.tryBeginStart()).toBe(true)
    g.endStart()

    // Rapid Enter+Click on SAS input: second call before endSasInput() returns false so 2 attempts aren't burned
    expect(g.tryBeginSasInput()).toBe(true)
    expect(g.tryBeginSasInput()).toBe(false)
    g.endSasInput()
    expect(g.tryBeginSasInput()).toBe(true)
    g.resetTransient()
    expect(g.tryBeginSasInput()).toBe(true)
    g.endSasInput()

    // Rapid confirmSas double-click
    expect(g.tryBeginSasConfirm()).toBe(true)
    expect(g.tryBeginSasConfirm()).toBe(false)
    g.endSasConfirm()

    // In-flight cancel blocks start, SAS input, SAS confirm, and duplicate cancel
    expect(g.tryBeginCancel()).toBe(true)
    expect(g.tryBeginCancel()).toBe(false)
    expect(g.tryBeginStart()).toBe(false)
    expect(g.tryBeginSasInput()).toBe(false)
    expect(g.tryBeginSasConfirm()).toBe(false)
    g.endCancel()

    expect(g.tryBeginStart()).toBe(true)
    g.resetAll()
    expect(g.tryBeginStart()).toBe(true)
    g.endStart()
  })
})
