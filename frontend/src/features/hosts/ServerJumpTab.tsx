import React from 'react'
import type { AuthType, JumpMode, ServerSaveRequest, ServerView, SSHKeyMeta } from '../../types'
import { NumericInput } from '../../shared/NumericInput'

interface Props {
  form: ServerSaveRequest
  editingServer: ServerView | null
  availableJumpServers: ServerView[]
  sshKeys: SSHKeyMeta[]
  onChange: (next: ServerSaveRequest) => void
}

export const ServerJumpTab: React.FC<Props> = ({
  form,
  editingServer,
  availableJumpServers,
  sshKeys,
  onChange,
}) => (
  <div className="space-y-4">
    <div>
      <label className="block text-xs text-ag-muted mb-1.5">跳板机模式</label>
      <div className="grid grid-cols-3 gap-2">
        {(
          [
            { id: 'none', label: '不使用跳板机' },
            { id: 'server', label: '选择已有服务器' },
            { id: 'custom', label: '自定义跳板机' },
          ] as { id: JumpMode; label: string }[]
        ).map((opt) => (
          <button
            key={opt.id}
            type="button"
            onClick={() => {
              const modeChanged = opt.id !== form.jumpHost.mode
              onChange({
                ...form,
                jumpHost: {
                  ...form.jumpHost,
                  mode: opt.id,
                  ...(modeChanged ? { keepExistingPassword: false } : {}),
                  ...(opt.id !== 'custom' ? { password: '', keepExistingPassword: false } : {}),
                },
              })
            }}
            className={`py-2 px-3 rounded-lg text-xs font-medium border transition ${
              form.jumpHost.mode === opt.id
                ? 'bg-amber-500/15 border-amber-400/60 text-amber-200'
                : 'bg-[#0d1017] border-ag-border text-ag-muted hover:text-ag-text'
            }`}
          >
            {opt.label}
          </button>
        ))}
      </div>
    </div>

    {form.jumpHost.mode === 'server' && (
      <div>
        <label className="block text-xs text-ag-muted mb-1.5">选择跳板服务器</label>
        <select
          className="ag-input"
          value={form.jumpHost.serverId}
          onChange={(e) => onChange({ ...form, jumpHost: { ...form.jumpHost, serverId: e.target.value } })}
        >
          <option value="">-- 请选择一台已保存的服务器作为跳板机 --</option>
          {form.jumpHost.serverId && !availableJumpServers.some((s) => s.id === form.jumpHost.serverId) && (
            <option value={form.jumpHost.serverId}>-- 原跳板服务器已删除/不可用 --</option>
          )}
          {availableJumpServers.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name} ({s.username}@{s.host}:{s.port})
            </option>
          ))}
        </select>
      </div>
    )}

    {form.jumpHost.mode === 'custom' && (
      <div className="space-y-3">
        <div className="grid grid-cols-12 gap-3">
          <div className="col-span-6">
            <label className="block text-xs text-ag-muted mb-1.5">跳板机地址 *</label>
            <input
              className="ag-input font-mono"
              placeholder="bastion.example.com"
              value={form.jumpHost.host}
              onChange={(e) => {
                const nextHost = e.target.value
                onChange({
                  ...form,
                  jumpHost: {
                    ...form.jumpHost,
                    host: nextHost,
                    ...(nextHost !== form.jumpHost.host && form.jumpHost.keepExistingPassword
                      ? { keepExistingPassword: false }
                      : {}),
                  },
                })
              }}
            />
          </div>
          <div className="col-span-2">
            <label className="block text-xs text-ag-muted mb-1.5">端口</label>
            <NumericInput
              min={1}
              max={65535}
              fallback={22}
              className="ag-input font-mono"
              value={form.jumpHost.port}
              onChange={(port) => onChange({ ...form, jumpHost: { ...form.jumpHost, port } })}
            />
          </div>
          <div className="col-span-4">
            <label className="block text-xs text-ag-muted mb-1.5">跳板机用户名</label>
            <input
              className="ag-input font-mono"
              value={form.jumpHost.username}
              onChange={(e) => onChange({ ...form, jumpHost: { ...form.jumpHost, username: e.target.value } })}
            />
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs text-ag-muted mb-1.5">跳板机认证方式</label>
            <select
              className="ag-input"
              value={form.jumpHost.authType}
              onChange={(e) => {
                const nextAuth = e.target.value as AuthType
                onChange({
                  ...form,
                  jumpHost: {
                    ...form.jumpHost,
                    authType: nextAuth,
                    ...(nextAuth === 'key' ? { password: '', keepExistingPassword: false } : {}),
                  },
                })
              }}
            >
              <option value="password">密码</option>
              <option value="key">已保存 SSH 密钥</option>
              <option value="both">密钥 + 密码</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-ag-muted mb-1.5">跳板机 SSH 密钥</label>
            <select
              className="ag-input"
              value={form.jumpHost.sshKeyId}
              onChange={(e) => onChange({ ...form, jumpHost: { ...form.jumpHost, sshKeyId: e.target.value } })}
            >
              <option value="">{sshKeys.length === 0 ? '-- 暂无可用密钥 --' : '-- 无 --'}</option>
              {form.jumpHost.sshKeyId && !sshKeys.some((k) => k.id === form.jumpHost.sshKeyId) && (
                <option value={form.jumpHost.sshKeyId}>-- 原关联密钥已删除/不可用 --</option>
              )}
              {sshKeys.map((k) => (
                <option key={k.id} value={k.id}>
                  {k.name}
                </option>
              ))}
            </select>
            {!form.jumpHost.sshKeyId && (form.jumpHost.authType === 'key' || (editingServer?.jumpHost?.mode === 'custom' && (editingServer.jumpHost.authType === 'key' || editingServer.jumpHost.authType === 'both'))) && (
              <p className="text-[11px] text-amber-300/90 mt-1">
                未关联跳板机密钥
              </p>
            )}
          </div>
        </div>

        {form.jumpHost.authType !== 'key' && (
          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label className="block text-xs text-ag-muted">
                跳板机密码{' '}
                {form.jumpHost.keepExistingPassword ? (
                  <span className="text-emerald-400">(已保存)</span>
                ) : (
                  editingServer?.jumpHost?.hasPassword && !form.jumpHost.password && (
                    <span className="text-amber-400">(保存后将清除原密码)</span>
                  )
                )}
              </label>
              {form.jumpHost.keepExistingPassword && (
                <button
                  type="button"
                  onClick={() =>
                    onChange({
                      ...form,
                      jumpHost: { ...form.jumpHost, password: '', keepExistingPassword: false },
                    })
                  }
                  className="text-[11px] text-rose-400 hover:text-rose-300 transition shrink-0"
                >
                  清除已保存密码
                </button>
              )}
            </div>
            <input
              type="password"
              className="ag-input font-mono"
              placeholder={form.jumpHost.keepExistingPassword ? '••••••••' : '输入跳板机密码'}
              value={form.jumpHost.password}
              onChange={(e) =>
                onChange({
                  ...form,
                  jumpHost: {
                    ...form.jumpHost,
                    password: e.target.value,
                    keepExistingPassword: false,
                  },
                })
              }
            />
          </div>
        )}

        <label className="flex items-center gap-2 text-xs text-ag-muted cursor-pointer">
          <input
            type="checkbox"
            checked={form.jumpHost.useMainProxy}
            onChange={(e) => onChange({ ...form, jumpHost: { ...form.jumpHost, useMainProxy: e.target.checked } })}
            className="rounded border-ag-border bg-[#0d1017] accent-indigo-500"
          />
          使用前置代理
        </label>
      </div>
    )}
  </div>
)
