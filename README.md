# 1001SSH

跨平台 SSH 与 SFTP 桌面客户端（Windows x64 & macOS Apple Silicon `arm64`），采用统一「如玉似冰」浅灰阶主题，支持代理与跳板机、本地加密保险库、运维快捷面板及多端同步。

![Release](https://img.shields.io/github/v/release/yellowdking/1001SSH?style=flat-square&color=10b981)
![Platform](https://img.shields.io/badge/Desktop-Windows%20x64%20%7C%20macOS%20arm64-6366f1?style=flat-square)
![Android](https://img.shields.io/badge/Mobile-Android-38bdf8?style=flat-square)

## 功能概览

- **服务器与网络隧道**：分组主机管理、独立 SSH 密钥库（导入、生成、一键部署公钥）、本地/远程/动态端口转发隧道、SOCKS5 / HTTP 代理、多级跳板机、主机指纹校验与测速。
- **自动 SFTP 文件管理**：复用当前 SSH 会话挂载 SFTP，支持目录浏览、拖拽上传、流式打包下载、跨机直传、在线文本编辑、远程压缩/解压与权限对齐。
- **高效终端体验**：多标签会话、tmux 自动续接、多会话广播输入、批量执行、运维面板（端口/进程/容器与 Compose 更新）、会话反向代理加速、底部实时监控栏、命令历史与快捷命令、6 组运维预设模板、智能命令与路径补齐、粘贴安全拦截、日志关键词高亮。
- **本地加密保险库与 WebDAV 同步**：Windows（`%APPDATA%\1001SSH\gsshconfig\vault.gsv`）与 macOS（`~/Library/Application Support/1001SSH/gsshconfig/vault.gsv`），支持解锁密码、手动锁定、本地快照恢复，以及基于独立同步密码的 WebDAV 自动加密同步与云端恢复。
- **多端同步**：
  - 移动端配套仓库：[1001SSH Android](https://github.com/yellowdking/1001SSH-Android)
  - 支持已配对设备推送、离线收件箱与扫码/房间码直传，支持自建中继：
    ```bash
    docker run --rm -v synctool_data:/data bbplin/synctool:latest init --public-host <公网IP>
    docker run -d --name synctool-relay --restart unless-stopped -p 54843:54843 -e SYNCTOOL_SPOOL_EPHEMERAL_WRAP=true -v synctool_data:/data bbplin/synctool:latest
    ```

## 下载与运行

前往 **[Releases](https://github.com/yellowdking/1001SSH/releases/latest)** 下载最新版 Windows 安装包：

- **Windows 10 / 11 (x64)**：`1001SSH-v<版本>-windows-amd64-setup.exe`（标准安装程序，默认安装到 `Program Files\1001SSH`，数据自动保存在 `%APPDATA%\1001SSH\gsshconfig`）。
- **macOS 11+ (Apple Silicon `arm64`)**：可参考下方命令在本地构建 `1001SSH.app`。

## 本地开发与构建

```bash
# 1. 前端单元测试与构建
cd frontend && npm install && npm test && npm run build && cd ..

# 2. 后端静态检查与单元测试
go vet ./...
go test -v -count=1 ./...
(cd core && go vet ./... && go test -count=1 ./...)

# 3. 生成图标并打包桌面端（Windows 或 macOS Apple Silicon）
python3 scripts/gen_icons.py
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1

# Windows:
wails build -clean -s -skipbindings -trimpath -ldflags "-s -w -X main.AppVersion=$(cat VERSION)"

# macOS Apple Silicon (.app):
wails build -platform darwin/arm64 -clean -s -skipbindings -trimpath -ldflags "-s -w -X main.AppVersion=$(cat VERSION)"
```
