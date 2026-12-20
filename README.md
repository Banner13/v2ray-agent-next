# Agent Next 1.0.0

Linux 上的 Xray 与 sing-box 管理程序。控制器内嵌 Vue 中文界面，默认只监听本机。每个启用且有有效用户的实例运行一个独立核心进程。可在单机使用，也可以通过双向 TLS 连接远端节点。项目与旧版 v2ray-agent 各自管理数据目录。

## 首次使用

当前目录里的 `agent` 是 Linux AMD64 程序。ARM64 用户可将 `dist/agent-linux-arm64` 安装为 `agent`。发布文件的 SHA-256 摘要见 `dist/SHA256SUMS`。运行时无需 Node.js 或 Go。

```bash
./agent serve
```

在运行服务的机器上打开 [控制台](http://127.0.0.1:9080)。首次启动会在 `./state/initial-password` 写入随机密码。使用同一系统账号在另一个终端查看它，登录后到「系统设置」修改。修改成功会移除初始密码文件。也可在首次启动前通过凭据管理器注入 `AGENT_PASSWORD`，长度为 12 至 72 字节。

1. 在「系统设置」安装需要的核心。固定版本为 Xray 26.11.9 和 sing-box 1.14.10。下载时验证内置 SHA-256，程序不会主动安装全局软件。
2. 在「实例」创建实例。默认回环地址仅供本机使用。普通公网入站需要 TLS 证书。Reality 需要目标主机名。订阅地址应填写客户端能到达的地址。
3. 在「用户与订阅」添加用户，勾选实例。只要有一个已启用、未过期且仍有额度的账号，实例就会启动。
4. 从「订阅」复制链接或查看本地生成的二维码。重置令牌只会更新订阅地址。要回收已下发的访问权限，还需停用用户或更换访问凭据。

默认数据目录随当前工作目录变化，建议长期运行时明确使用 `--data /绝对路径`。目录权限需为 0700，进程应使用独立的普通用户。控制器退出会停止其本机核心进程，远程节点可以继续独立运行。示例 systemd 单元见 [deploy/agent.service](deploy/agent.service)。

## CLI 与版本管理

服务运行期间在同一目录中执行以下命令。CLI 使用 `state/admin.token`。远端 CLI 需使用 HTTPS 并提供 `AGENT_ADMIN_TOKEN`。默认地址可用 `--url` 更改。`agent install xray` 和 `agent install sing-box` 直接写入数据目录，需在该目录没有进程运行时执行。

```bash
./agent status
./agent tui
./agent plan examples/local.yaml
./agent apply examples/local.yaml
./agent history
./agent audit
```

**apply 是完整替换**。示例文件只适用于空白环境。`config` 和 `plan` 输出含密钥的完整内容，避免记录到共享终端、流水线或版本库。可导出 `config` 后保留 Revision 编辑 Spec，发布时检查版本冲突。直接提交 Spec 使用执行命令时的当前版本。省略的用户凭据按同名用户继承，新用户自动生成。预览时生成的新凭据仅在保存预览输出并应用该输出时复用。

`plan` 检查模型和变更类别。`apply` 在启动本地实例前还会调用核心的配置检查，失败时尝试恢复原进程。`rollback ID` 将指定版本作为新版本发布，也会恢复当时的令牌和私钥。远程节点异步应用，检查概览上的同步状态和告警。多个节点之间没有全局原子提交。

## 协议、订阅与流量

| 核心 | 入站 |
|---|---|
| Xray | VLESS、VMess、Trojan、SOCKS5、Reality Vision、Reality XHTTP |
| sing-box | VLESS、VMess、Trojan、SOCKS5、Reality Vision、Hysteria2、TUIC、AnyTLS、Naive |

路由支持按域名后缀依序匹配直连、拒绝和 SOCKS5 出口，DNS 服务器填写 IP。Xray 的 VLESS 系列支持通过运行时 API 增删用户，其他配置变更可能重启对应进程。实例按节点和传输类型独占端口。服务不会自动修改防火墙、Nginx、系统证书或 crontab。

`GET /s/{token}?format=base64|raw|clash|sing-box` 按客户端格式生成订阅。sing-box 格式跳过 XHTTP，Clash 格式跳过 Naive。不同客户端版本的支持范围有差异。Naive 出站需要兼容的 Cronet 库。原始 URI 与二维码含访问凭据，仅在可信环境使用。

流量包括上传和下载。用量为累计字节数，0 表示不限额。过期时间为 Unix 秒。Xray SOCKS5 不支持按用户限额。统计按秒采样，本地约每 4 秒应用额度，远端约每 3 秒同步。已建立连接、断线、重启和采样间隔都会影响计数与停用时点，不能作为精确计费依据。断线期间远端继续执行到期时间，跨节点额度和撤销要等恢复连接。CPU 与内存读取 Linux /proc，容器内可能显示宿主机值。

## 安全、证书和接口

- 默认管理地址仅允许本机。建议通过 SSH 隧道管理，订阅可单独交给反向代理。[Caddy 示例](deploy/Caddyfile) 只转发订阅路径。将 `AGENT_ORIGIN` 设置为实际 HTTPS 根地址，避免末尾斜线。设置后应在匹配的 HTTPS 来源使用浏览器，或单独用 CLI 管理。直接对外监听还需要 `AGENT_TLS_CERT` 与 `AGENT_TLS_KEY`。固定 Host 白名单与浏览器来源检查均打开。
- 支持单管理员、可选 TOTP、通行密钥及管理员和只读两类 API 令牌。使用通行密钥时请选 HTTPS 域名或 localhost，注册和登录使用同一来源。`AGENT_VIEWER_TOKEN` 允许查看状态、历史、审计、事件和指标。自设令牌应为至少 32 字符的高强度随机值。管理员令牌可读取私钥，独立于网页登录。
- 导入 PEM 证书时会核对域名和私钥。自动签发需自行确认 CA 条款后设置 `AGENT_ACME_AGREE=1` 和 `AGENT_ACME_EMAIL`。可通过 `AGENT_DNS_TOKEN` 使用 Cloudflare DNS 验证，否则需保证 ACME 验证端口可用。先保存自动证书，点「检查续签」，签发完成后再分配给实例。控制器每小时检查一次。自动签发仅管理实例证书。
- [OpenAPI](openapi.yaml) 列出管理和订阅接口。API 使用 Bearer 令牌或会话 Cookie。写操作以 JSON 发送当前 Base 版本。`GET /api/events` 返回 SSE，`GET /api/metrics` 返回 Prometheus 指标。配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 可导出配置发布追踪。告警显示在面板及指标中。
- 手动安装使用锁定的上游发布包。自动更新仅适用于控制器本机已安装的核心。设置 `AGENT_AUTO_UPDATE=1`、`AGENT_RELEASE_URL`、`AGENT_RELEASE_KEY` 后每 24 小时检查一次。HTTPS 清单为由 Core、Arch、Version、URL、SHA256 字段组成的 JSON 数组。对原始字节的 Ed25519 二进制签名位于同地址追加 `.sig`，公钥采用标准 Base64。仅使用自己信任且实施版本审核的签名源。

## 部署与多节点

`docker compose up -d --build` 使用当前目录的 Linux `agent`。在 Linux 上使用主机网络、只读根文件系统、非 root 用户和独立数据卷，不挂载 Docker Socket。使用 `docker compose exec controller cat /data/state/initial-password` 在私密终端获取首次密码。控制器在同一容器内监督核心进程。不要同时用原生和 Compose 占用同一端口。`AGENT_PORT` 可调整 Compose 的回环端口。

多节点示例在控制器数据目录下生成独立身份。控制器使用本机测试地址，跨主机部署时将 gRPC 监听地址与端点改成可达的管理网地址。

```bash
./agent issue ca
./agent issue controller
./agent issue edge01
./agent serve --cluster 127.0.0.1:9443
```

在面板添加节点 `edge01`。将 `state/pki/edge01` 目录安全地交给对应节点，放在节点私有数据目录的 `pki/edge01` 下。CA 私钥和控制器私钥留在控制端。远程节点使用不同的目录和独立 SQLite 数据库，预装需要的核心。

```bash
./agent --data ./edge-state install sing-box
./agent --data ./edge-state node edge01 127.0.0.1:9443
```

节点只接收分配给它的实例。节点证书有效期一年，CA 五年。需要自行安排更换。退役节点时先停用并确认同步，再清理对应节点身份。不要复用仍持有旧证书的节点名称。

默认使用 SQLite WAL。在单控制器模式下，设置 `AGENT_DATABASE_URL` 可改用专用 PostgreSQL 数据库。连接应使用受信任的 TLS 配置。切换后不会自动复制原有数据。管理程序使用 Go database/sql、pgx 和带版本的加密快照。只运行一个控制器写入同一个数据库。

## 迁移与恢复

```bash
./agent migrate /etc/v2ray-agent review.json
./agent plan review.json
```

导入工具只读扫描 Xray、sing-box 和 Docker 的入站账号，写入权限为 0600 的新草稿。所有实例默认停用，地址设为回环。证书引用 REPLACE_ME 需要替换。检查 stderr 提示，逐项核对传输方式、用户、路由、端口和证书。旧版多协议复用、WARP、端口跳跃和系统优化脚本不自动移植。不要在生产环境直接应用未审阅的草稿。

`state/master.key` 用于解密数据库记录，丢失将无法读取。应与数据库备份分离保管。活动核心的运行时 JSON、节点身份、ACME 文件和初始凭据仍以受文件权限保护的明文形式存在于数据目录。请限制目录访问，生产环境宜使用加密磁盘。

`agent backup FILE` 和 `agent restore FILE` 从 `AGENT_BACKUP_PASSWORD` 获取独立口令，至少 12 字节。备份包含当前服务配置、账号、实例私钥和流量记录。恢复会替换当前状态并新增配置版本。登录账户、审计、历史版本、节点身份和 ACME 存储需另行保管。控制器进程配置同一环境变量后，每 24 小时生成一次加密备份并保留最近 7 份。

## 构建与验证

- 构建环境为 Linux、Go 1.27.5、Node.js 22 和 npm。`make build` 构建前端并嵌入程序。`make release` 生成两个架构的静态文件与摘要。
- `make test` 执行 vet 和带竞态检查的测试。`make integration` 安装固定版本核心并执行真实集成测试。设置 `TEST_PG` 可加入 PostgreSQL 测试，每次使用全新的空测试库。真实核心测试只用本机测试流量。
- 浏览器测试用独立的空数据目录。安装 Xray 后启动临时控制器，监听 `127.0.0.1:19080`。设置 `AGENT_TEST_DIR` 指向该目录，执行 `node web/smoke.mjs`。使用 Playwright Chromium，可通过 `CHROMIUM_BIN` 指定浏览器。测试会创建账号、实例和虚拟通行密钥。
- 本地验收包含核心启动、VLESS 数据传输、流量统计、故障回滚、9 种 sing-box 出站配置校验、浏览器与容器启动、PostgreSQL 和同机模拟跨节点重连。没有执行公网证书签发、第三方客户端全协议实连、生产负载和 ARM64 实机测试。外部签名发布源由部署方提供。

字体采用 Noto Sans SC，许可见 [OFL](web/OFL-NotoSansSC.txt)。二进制不包含 Xray 或 sing-box，安装时独立获取。
