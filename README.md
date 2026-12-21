# antigravity-keepalive (Windows)

用于 Windows 的本地 HTTP/2 保活代理网关（纯 Go 实现，零第三方依赖），解决 Google Antigravity 在模型长思考或流式静默等待期间，因代理中转节点约 20~60 秒静默断连导致的卡死与 `stream idle timeout (5m0s)` 断流问题。

## 特性

- **零入侵**：不修改现有代理客户端（Clash / FlClash 等）、不修改 Antigravity 安装文件、不向 Windows 系统受信任根证书库导入任何证书。
- **按需保活**：仅在活跃流静默时发送 HTTP/2 PING 维持链路，空闲连接在 8 秒后主动关闭，不发送纯空闲心跳。
- **最小拦截面**：仅对 3 个 Google LLM API 域名的 `443` 端口做本地 TLS 终结与 HTTP/2 转发，其余所有域名与端口均走纯 TCP 透传。
- **单二进制原生服务**：内置网关、纯 Go 证书生成、Windows SCM 服务宿主（`NT AUTHORITY\LocalService`）与 NTFS 权限隔离。
- **一键管理**：仅需一个 `antigravity-keepalive.cmd` 脚本完成编译、安装、启停、重启、状态检查与连通性探测。

---

## 环境要求

- Windows 10 / 11（64 位）
- [Go 1.24+](https://go.dev/dl/)（用于首次编译与更新；部署后执行 `stop` / `status` / `probe` 无需 Go 环境）
- 本机已运行 HTTP 代理（默认 `127.0.0.1:7890`，支持通过环境变量自定义端口或改为 `direct` 直连）

---

## 快速开始

### 方式一：双击交互菜单（推荐）

双击运行 `antigravity-keepalive.cmd`，按提示选择操作（需要管理员权限的操作会自动请求 UAC 提权）：

- `[1]` 启动 / 更新网关（Start / Update）
- `[2]` 停止并卸载网关（Stop / Uninstall）
- `[3]` 强制重新编译并重启网关（Restart）
- `[4]` 查看运行状态（Status，无需管理员权限）
- `[5]` 状态检查 + 端到端探测（Probe，无需管理员权限）
- `[0]` 退出

### 方式二：命令行

```cmd
antigravity-keepalive.cmd start     :: 编译部署并启动开机自启 Windows 服务
antigravity-keepalive.cmd stop      :: 停止并删除服务、清除用户环境变量、确认端口释放
antigravity-keepalive.cmd restart   :: 强制重新编译并重启服务
antigravity-keepalive.cmd status    :: 查看服务、健康检查、上游代理、证书与环境变量状态
antigravity-keepalive.cmd probe     :: 在 status 基础上经网关探测 Google HTTP/2 连通性
```

> **重要**：首次执行 `start` 后，请**完全退出并重启 Antigravity**（系统托盘右键 → Quit），使其加载新写入的用户级环境变量。

---

## 工作原理

```text
Antigravity language_server
   │  AGY_LLM_GATEWAY_PROXY_URL=http://127.0.0.1:18765
   ▼
antigravity-keepalive.exe (127.0.0.1:18765, Windows 服务)
   ├─ 白名单 3 个域名且端口 443：本地 TLS 终结 → Go 标准库 HTTP/2 上游连接
   └─ 其余所有域名/端口（登录、鉴权、遥测等）：纯 TCP 透明隧道（不解包）
   │  CONNECT 127.0.0.1:7890（复用现有代理，或设为 direct 直连）
   ▼
Go 原生 TLS + ALPN ["h2", "http/1.1"]  →  中转节点  →  Google API
   │  活跃流静默 15s 发送 HTTP/2 PING（15s 无 ACK 判死）；
   │  无活跃流的空闲连接在 8s 主动关闭
   ▼
SSE 逐块零缓冲直写；HTTP/2 Trailer 原样透传；中途断流主动中止下游
```

### 传输与兼容策略

1. **最小拦截白名单**（仅限端口 `443`，其余一律 TCP 直通）：
   - `daily-cloudcode-pa.googleapis.com`
   - `generativelanguage.googleapis.com`
   - `cloudcode-pa.googleapis.com`
2. **原生 Go TLS / HTTP/2**：上游使用 Go 标准库默认 `crypto/tls` 与 `net/http` HTTP/2（系统根证书、默认密码套件与 ALPN `["h2", "http/1.1"]`）。
3. **无纯空闲心跳**：默认 `PingInterval = 15s`、`IdleConnTimeout = 8s`（强制约束 `IdleConnTimeout < PingInterval`）。仅在活跃流静默时发送 PING 保活；空闲连接 8 秒即关闭，避免发送无意义心跳或复用已被中转节点静默回收的旧连接。
4. **严格透明透传**：
   - 仅移除 RFC 跳点头（`Connection`、`Keep-Alive`、`Transfer-Encoding` 等），保留 HTTP/2 所需的 `TE: trailers`；
   - `DisableCompression: true`，不自动注入 `Accept-Encoding` 或透明解压响应；
   - 不自动补充 `User-Agent`、`X-Forwarded-For` 或 `Via`，3xx 响应与 Trailer 原样透传；
   - `GetBody = nil`，不静默重放非幂等流式 POST；上游流中途出错时以 `http.ErrAbortHandler` 中止下游流，不伪造正常 EOF。
5. **不主动制造探测请求**：`start`、`restart`、`status` 仅检查本地代理端口连通性；仅在手动运行 `probe` 时发起一次端到端 HTTP/2 探测。

---

## 环境变量

### 自动配置的 Antigravity 变量（`start` 写入 / `stop` 清除）

```text
AGY_LLM_GATEWAY_PROXY_URL = http://127.0.0.1:18765
AGY_LLM_GATEWAY_CA_CERT   = %ProgramData%\AntigravityKeepalive\certs\ca.pem
AGY_CA_CERT               = %ProgramData%\AntigravityKeepalive\certs\ca.pem
```

### 可选网关配置（默认开箱即用，通常无需设置）

在执行 `antigravity-keepalive.cmd start` 前设置以下变量即可持久化写入服务启动参数，后续 `status` / `probe` / `restart` / `stop` 会自动继承已安装服务的配置：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AGY_KEEPALIVE_PORT` | `18765` | 本地回环监听端口（`1..65535`） |
| `AGY_KEEPALIVE_UPSTREAM_PORT` | `7890` | 本机上游 HTTP 代理端口（如 Clash / FlClash） |
| `AGY_KEEPALIVE_UPSTREAM` | `http://127.0.0.1:7890` | 完整上游代理地址（仅支持无认证 `http://host:port`），设为 `direct` 可直连 |
| `AGY_KEEPALIVE_PING_SEC` | `15` | 活跃流静默时发送 HTTP/2 PING 的间隔（秒，至少 `2`） |
| `AGY_KEEPALIVE_PING_TIMEOUT_SEC` | `15` | HTTP/2 PING 等待 ACK 超时（秒） |
| `AGY_KEEPALIVE_IDLE_SEC` | `8` | 纯空闲连接提前关闭时间（秒，自动约束小于 `PING_SEC`） |

---

## 服务规格与权限隔离

网关部署在 `%ProgramData%\AntigravityKeepalive`（默认 `C:\ProgramData\AntigravityKeepalive`），启动时通过 Win32 SDDL API 覆写保护性 DACL，并拒绝重解析点（symlink/junction）：

| 项目 | 说明 |
|---|---|
| 服务名 / 显示名 | `AntigravityKeepalive` / `Antigravity Keepalive Gateway` |
| 启动与恢复 | 开机自启；异常退出后按 `5s / 10s / 30s` 自动重启（24 小时重置计数） |
| 运行账户 | `NT AUTHORITY\LocalService`（仅监听 `127.0.0.1` 回环地址） |
| 二进制与根目录 | 仅 `Administrators / SYSTEM` 可写；`LocalService` 与当前用户只读执行 (RX) |
| 证书与私钥（`certs\`） | 纯 Go 生成；**CA 私钥仅驻留内存不落盘**；`leaf.key` 仅管理员与 `LocalService` 可读，普通用户不可读；`ca.pem` / `leaf.pem` 只读 |
| 运行日志（`logs\gateway.log`） | 仅记录方法、路径、状态码、协议、字节数与耗时，**不记录 Header / Body / Query / Token**；单文件 5MB 轮转 `.1`，旧轮转日志超 7 天自动清理 |

---

## 验证与开发测试

```powershell
# 查看状态并执行一次端到端 Google HTTP/2 探测
.\antigravity-keepalive.cmd probe

# 运行全部单元与集成测试
go test -v -count=1 ./...

# 查看最近日志
Get-Content "$env:ProgramData\AntigravityKeepalive\logs\gateway.log" -Tail 30
```

正常运行后，`logs\gateway.log` 会输出类似记录：

```text
2026-12-15 20:18:20 | start | listening=127.0.0.1:18765 upstream=127.0.0.1:7890 whitelist=3 ping=15s pingTimeout=15s idleClose=8s
2026-12-15 20:18:32 | req | daily-cloudcode-pa.googleapis.com POST /v1internal:streamGenerateContent 200 HTTP/2.0 3973B 10415ms
```

---

## 项目结构

| 文件 | 职责 |
|---|---|
| `antigravity-keepalive.cmd` | 统一管理脚本（交互菜单、CLI、UAC 提权、环境透传与自动编译） |
| `main.go` | CLI 入口（`service / run / start / restart / stop / status / version`）与配置解析 |
| `gateway.go` | 回环代理、白名单 TLS 终结、Go HTTP/2 保活传输、头/体/Trailer 透传、TCP 隧道 |
| `cert.go` | 纯 Go RSA-2048 自签 CA 与多域名 SAN 叶子证书生成与校验 |
| `logger.go` | 线程安全日志器（5MB 轮转、锁冲突退避、7 天自动清理） |
| `service_windows.go` | 原生 Windows SCM 服务宿主（Win32 `StartServiceCtrlDispatcherW`） |
| `manage_windows.go` | 服务注册/启停/回滚、Win32 SDDL 权限加固、端口归属检查与环境变量管理 |
| `gateway_test.go` | 单元与集成测试（HTTP/2 PING 帧嗅探、零空闲 PING、Trailer、并发关闭、NTFS SDDL） |
| `go.mod` | Go 模块定义（`go 1.24`，零第三方依赖） |

---

## 卸载与清理

运行 `antigravity-keepalive.cmd stop`（或在双击菜单中选择 `[2]`），停止并删除 Windows 服务、清除全部 3 个用户级环境变量，然后重启 Antigravity 即可恢复直连。

如需彻底删除运行目录、证书与日志，可在管理员 PowerShell 中执行：

```powershell
Remove-Item "$env:ProgramData\AntigravityKeepalive" -Recurse -Force
```
