# Agent Next 1.0.1

Linux 上的 Xray 与 sing-box 管理程序。控制器内嵌 Vue 中文界面，默认只监听本机。每个启用且有有效用户的实例运行一个独立核心进程。可在单机使用，也可以通过双向 TLS 连接远端节点。项目与旧版 v2ray-agent 各自管理数据目录。

## 首次使用

当前目录里的 `agent` 是 Linux AMD64 程序。ARM64 用户可将 `dist/agent-linux-arm64` 安装为 `agent`。发布文件的 SHA-256 摘要见 `dist/SHA256SUMS`。运行时无需 Node.js 或 Go。

```bash
./agent serve
```

在运行服务的机器上打开 [控制台](http://127.0.0.1:9080)。首次启动会在 `./state/initial-password` 写入随机密码。使用同一系统账号在另一个终端查看它，登录后到「系统设置」修改。修改成功会移除初始密码文件。也可在首次启动前通过凭据管理器注入 `AGENT_PASSWORD`，长度为 12 至 72 字节。

1. 在「系统设置」安装需要的核心。固定版本为 Xray 26.11.9 和 sing-box 1.14.10。下载时验证内置 SHA-256，程序不会主动安装全局软件。
2. 按下文「域名与 TLS 证书」准备连接地址。普通公网 TLS 实例先在「证书」导入或申请证书；Reality 不绑定证书，需要填写目标域名。
3. 在「实例」创建实例，填写监听 IP、端口和客户端能到达的主机名或 IP，并选择证书或填写 Reality 目标域名。默认回环地址仅供本机使用。
4. 在「用户与订阅」添加用户，勾选实例。只要有一个已启用、未过期且仍有额度的账号，实例就会启动。
5. 从「订阅」复制链接或查看本地生成的二维码。「重置订阅令牌」仅更新订阅地址。「重置全部访问凭据」更换用户 UUID、密码及订阅令牌，保留累计用量。客户端需重新订阅。已建立的连接可能继续存在，远端节点在同步后执行变更。

默认数据目录随当前工作目录变化，建议长期运行时明确使用 `--data /绝对路径`。目录权限需为 0700，进程应使用独立的普通用户。控制器退出会停止其本机核心进程，远程节点可以继续独立运行。示例 systemd 单元见 [deploy/agent.service](deploy/agent.service)。

## 域名与 TLS 证书

### 哪些场景需要证书

| 场景 | 当前程序的要求 |
|---|---|
| VLESS、VMess、Trojan | 监听非回环地址时必须绑定 TLS 证书；回环地址可不绑定，用于本机测试 |
| Hysteria2、TUIC、AnyTLS、Naive | 必须绑定 TLS 证书，包括监听回环地址时 |
| Reality Vision、Reality XHTTP | 不申请或绑定实例证书；填写 Reality 目标域名，程序自动生成所需密钥参数 |
| SOCKS5 | 当前仅允许监听回环地址，不能绑定 TLS 证书 |
| 管理面板与订阅 HTTPS | 使用反向代理的证书，或通过 `AGENT_TLS_CERT`、`AGENT_TLS_KEY` 配置控制器证书；与实例证书分别配置 |

界面中的几个地址用途不同：

- **监听 IP（`Listen`）**：核心在所在节点上绑定的 IP，例如 `127.0.0.1` 仅供本机访问，`0.0.0.0` 监听全部 IPv4 网卡。这里不能填写域名。
- **订阅地址（主机名或 IP，`Host`）**：写入订阅内容的节点连接地址，例如 `node.example.com`。只填主机名或 IP，不含 `https://`、端口或路径；它不是 `/s/{token}` 订阅链接。
- **证书域名（`Domain`）**：证书覆盖的名称，例如 `node.example.com`，普通 TLS 订阅会将其作为 SNI。建议入门配置使用与 `Host` 相同的域名；使用 IP 连接时也要保留正确的证书域名。
- **Reality 目标域名（`Target`）**：目标 TLS 服务的主机名，当前实现连接其 443 端口，并将它作为客户端 SNI。它与节点连接地址用途不同，不应为了节点部署而将该目标域名解析到节点。使用 Reality 时，节点连接地址可以直接填写公网 IP，无需为节点自备域名和证书。

### 普通 TLS 实例：解析域名、准备证书、绑定实例

以下以 `node.example.com` 为例，操作时替换为自己的域名。

1. 在 DNS 服务商添加 A 记录，指向**运行实例的节点**公网 IPv4；有可用 IPv6 时再添加 AAAA 记录。直连部署使用 DNS 解析模式。若使用 Cloudflare，节点记录设为「仅 DNS」，不要直接套用网站的 HTTP 代理配置。
2. 在「证书」新增证书，名称例如 `node-tls`，证书域名填写 `node.example.com`。已有证书时，粘贴证书链 PEM 和匹配的私钥 PEM，保存。程序会检查域名与密钥是否匹配，客户端还需信任签发该证书的 CA。
3. 没有证书时，按下一节配置自动签发；等证书签发成功后再绑定实例。
4. 在「实例」选择节点、核心和协议，监听 IP 填写 `0.0.0.0`，订阅地址填写 `node.example.com`，TLS 证书选择 `node-tls`。监听端口可用未占用的 `8443` 等端口，不要求与证书申请端口相同。
5. 在节点防火墙、云安全组及必要的 NAT 转发中放行实例端口：Hysteria2、TUIC 使用 UDP，其余上述实例使用 TCP。程序不会自动配置这些规则。添加并启用授权用户后，检查实例运行状态，再导入客户端订阅。

### 自动签发与续签

自动签发在**控制器**执行。先阅读并同意所使用 CA 的条款，再为控制器进程配置环境变量并重启；例如在前台启动时：

```bash
export AGENT_ACME_AGREE=1
export AGENT_ACME_EMAIL='admin@example.com'
./agent --data /绝对路径/state serve
```

根据部署选择验证方式：

- **Cloudflare DNS 验证**：在启动控制器前，通过凭据管理器向其环境注入 `AGENT_DNS_TOKEN`。令牌需要读取区域和编辑 DNS 的权限，具体见 [Cloudflare provider 说明](https://github.com/libdns/cloudflare)。此方式不需要开放用于 ACME 验证的入站端口，适用于控制器与实例分处不同主机的情况；节点连接域名仍需解析到实际节点。
- **HTTP / TLS-ALPN 验证**：不设置 `AGENT_DNS_TOKEN` 时，域名必须解析到可接收验证请求的控制器，公网 TCP 80 或 443 上对应的验证请求必须能够到达它。还需保证控制器有权限绑定相应端口且端口未被其他服务占用；不能只放行管理端口 9080 或实例端口 8443。详细要求见 [CertMagic 文档](https://github.com/caddyserver/certmagic#requirements)。现有反向代理或核心占用验证端口时，可使用 DNS 验证或导入外部签发的证书。

使用 systemd 时将这些变量配置到控制器服务的运行环境；使用 Compose 时需补充到服务的 `environment` 或 `env_file`，当前 `compose.yaml` 不会自动传入上述 ACME 变量。

随后在「证书」新增记录，填写名称、证书域名，勾选「自动签发与续签」，保存后点击「检查续签」。确认已取得证书，再到「实例」选择它。失败时查看「版本与审计」和控制器日志。控制器启动及每小时检查一次，在证书缺失或剩余有效期不超过 30 天时触发证书维护。远程实例通过节点同步获得证书更新。

### 管理面板与订阅域名

实例证书不会自动让 `http://127.0.0.1:9080` 变为 HTTPS。若需要通过 `https://sub.example.com/s/{token}` 分发订阅，将该域名解析到反向代理所在主机，由反向代理配置 HTTPS，并设置控制器的 `AGENT_ORIGIN=https://sub.example.com`。使用 [Caddy 示例](deploy/Caddyfile) 时，还要在 Caddy 进程环境中设置 `AGENT_DOMAIN=sub.example.com`；该示例只公开 `/s/*`，不会公开管理面板。反向代理与实例若部署在同一主机，需分别安排监听端口。

`AGENT_ORIGIN` 只是声明外部来源，不会申请证书或配置 DNS。设置后浏览器写请求必须来自该 HTTPS 来源；只开放订阅路径时可用 CLI 管理。若要通过浏览器管理面板，需要另行提供匹配该来源的 HTTPS 管理入口。控制器直接对外提供 HTTPS 时，设置 `AGENT_TLS_CERT` 为证书链文件路径、`AGENT_TLS_KEY` 为私钥文件路径，并配置匹配实际域名及端口的 `AGENT_ORIGIN`。内置 ACME 只管理实例证书，不负责这些控制器证书文件。多节点的 `agent issue` 签发的是节点通信身份，也不能代替面向客户端的 TLS 证书。

## CLI 与版本管理

服务运行期间在同一目录中执行以下命令。CLI 使用 `state/admin.token`。远端 CLI 需使用 HTTPS 并提供 `AGENT_ADMIN_TOKEN` 或 `AGENT_ADMIN_TOKEN_FILE`。默认地址可用 `--url` 更改。`agent install xray` 和 `agent install sing-box` 直接写入数据目录，需在该目录没有进程运行时执行。

```bash
./agent status
./agent tui
./agent plan examples/local.yaml
./agent apply examples/local.yaml
./agent history
./agent audit
```

**apply 是完整替换**。示例文件只适用于空白环境。`config` 和 `plan` 输出含密钥的完整内容，避免记录到共享终端、流水线或版本库。可导出 `config` 后保留 Revision 编辑 Spec，发布时检查版本冲突。直接提交 Spec 使用执行命令时的当前版本。省略的用户凭据按同名用户继承，新用户自动生成。预览时生成的新凭据仅在保存预览输出并应用该输出时复用。

`plan` 检查模型和变更类别。`apply` 在启动本地实例前还会调用核心的配置检查，失败时尝试恢复原进程。`rollback ID` 将指定版本作为新版本发布。实例私钥、路由和证书随历史配置恢复。用户凭据另行处理，见下文。远程节点异步应用，检查概览上的同步状态和告警。多个节点之间没有全局原子提交。

### 用户凭据与恢复

- `agent rotate USER` 只更换订阅令牌。`agent reset USER` 同时更换 UUID、密码和订阅令牌。两者均可传入用户名或当前 UUID，建议使用用户名以免在终端历史中记录凭据。执行完整重置后请从管理界面重新分发链接。
- 自本版本起，更换或删除的用户凭据会在当前数据库单独记录撤销状态。`plan` 和 `apply` 拒绝重新提交这些凭据。升级不会自动更换已下发的凭据。若此前向不受信任的只读客户端开放过用户统计，请按需执行完整重置。
- 回滚和在已有配置的数据库中恢复备份时，按 UUID 和完整重置记录匹配用户，保留现行凭据和停用状态。找不到对应用户时生成全新凭据并停用，需重新审核后启用。实例授权、额度、到期时间等仍随历史配置恢复，请复核。仅同名不会继承历史凭据。
- **空库灾难恢复**会采用备份内的用户凭据。独立备份不含数据库撤销记录，请在隔离环境核对备份时间与撤销事项，重新分发必要的凭据后再开放服务。请勿使用旧版控制器写入已升级的数据库。

## 协议、订阅与流量

| 核心 | 入站 |
|---|---|
| Xray | VLESS、VMess、Trojan、SOCKS5、Reality Vision、Reality XHTTP |
| sing-box | VLESS、VMess、Trojan、SOCKS5、Reality Vision、Hysteria2、TUIC、AnyTLS、Naive |

路由支持按域名后缀依序匹配直连、拒绝和 SOCKS5 出口，DNS 服务器填写 IP。Xray 的 VLESS 系列支持通过运行时 API 增删用户，其他配置变更可能重启对应进程。实例按节点和传输类型独占端口。服务不会自动修改防火墙、Nginx、系统证书或 crontab。

`GET /s/{token}?format=base64|raw|clash|sing-box` 按客户端格式生成订阅。sing-box 格式跳过 XHTTP，Clash 格式跳过 Naive。不同客户端版本的支持范围有差异。Naive 出站需要兼容的 Cronet 库。原始 URI 与二维码含访问凭据，仅在可信环境使用。

### 客户端分流订阅

在「用户与订阅」打开用户的「订阅」，选择分流方式，再复制对应客户端的链接。默认选项是国内与局域网直连、其余走代理；可改为全部代理（仍保留局域网直连），广告域名拦截默认关闭。此设置用于生成客户端配置链接，不会修改服务器实例的出口规则。单独的网站分组可在 sing-box / Mihomo 客户端中选择不同节点。

| 客户端 | 导入方式 |
|---|---|
| sing-box 1.14.x | 导入 `?format=sing-box&routing=cn`，包含 TUN、本机混合代理端口 2080、DNS、节点选择和分流规则；桌面运行 TUN 需相应系统权限 |
| Clash Meta / Mihomo | 导入 `?format=clash&routing=cn`，包含本机混合代理端口 7890、DNS、策略组和规则提供器；旧版 Clash 不在完整配置兼容范围内 |
| Shadowrocket | 首页添加 `?format=base64` 节点订阅；在「配置」中另行添加 `?format=shadowrocket&routing=cn` 并启用，将全局路由设为「配置」。配置中的 `PROXY` 使用客户端选择的节点 |

将 `routing=cn` 改为 `routing=global` 可生成仅保留局域网直连的代理配置；追加 `&ads=1` 启用广告域名拦截。通用二维码只包含节点订阅，不包含上述分流选项。Base64 / raw 节点链接不支持携带分流规则。

不带 `routing` 的原有链接行为保持兼容：sing-box 仍仅输出出站节点，Clash 仍输出简单的 `MATCH,Agent` 配置。完整配置只包含该用户获准使用且启用的实例；没有兼容节点时返回 404。过期、停用、达到额度及已撤销订阅令牌的访问限制同样适用于分流配置。

规则参考 [mack-a 的客户端模板](https://github.com/mack-a/v2ray-agent/blob/master/documents/sing-box.json)，使用 [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat) 的 sing-box `.srs` 和 Mihomo YAML，以及 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script) 的 Shadowrocket 列表。局域网规则先匹配，其次是可选广告拦截、YouTube / Netflix / OpenAI 服务规则、国内域名与 IP，最后走默认代理。规则分类可能误判，可切换全局模式或在客户端添加例外。

规则由客户端直接下载；订阅令牌、节点密码不会发送给规则库。sing-box / Mihomo 每日检查规则更新，并使用本地缓存；Shadowrocket 的远程列表更新由客户端管理。首次导入需要成功下载规则，不能将未完成下载视为已启用分流。sing-box 默认缓存文件和 Mihomo 的 `rules` 目录需可写。规则源不可达时，应检查客户端错误和已有缓存；不要删除缓存后反复重新导入。规则文件格式有别，不能直接粘贴到服务器端「域名后缀」输入框。

流量包括上传和下载。用量为累计字节数，0 表示不限额。过期时间为 Unix 秒。Xray SOCKS5 不支持按用户限额。统计按秒采样，本地约每 4 秒应用额度，远端约每 3 秒同步。已建立连接、断线、重启和采样间隔都会影响计数与停用时点，不能作为精确计费依据。断线期间远端继续执行到期时间，跨节点额度和撤销要等恢复连接。CPU 与内存读取 Linux /proc，容器内可能显示宿主机值。

## 安全、证书和接口

- 默认管理地址仅允许本机。建议通过 SSH 隧道管理，订阅可单独交给反向代理。[Caddy 示例](deploy/Caddyfile) 只转发订阅路径。将 `AGENT_ORIGIN` 设置为实际 HTTPS 根地址，避免末尾斜线。设置后应在匹配的 HTTPS 来源使用浏览器，或单独用 CLI 管理。直接对外监听还需要 `AGENT_TLS_CERT` 与 `AGENT_TLS_KEY`。固定 Host 白名单与浏览器来源检查均打开。
- 支持单管理员、可选 TOTP、通行密钥及管理员和只读两类 API 令牌。使用通行密钥时请选 HTTPS 域名或 localhost，注册和登录使用同一来源。`AGENT_VIEWER_TOKEN` 允许查看状态、历史、审计、事件和指标。只读状态和事件流只提供节点资源、运行数、实例用量、告警数量等汇总信息，不返回用户 UUID、节点原始报告和错误详情。只读审计隐藏来源 IP 并只显示事件类别。自设令牌应为至少 32 字符的高强度随机值，两个角色必须使用不同值。管理员令牌可读取私钥，独立于网页登录。
- 默认管理员令牌文件为 `state/admin.token`。也可以指定 `AGENT_ADMIN_TOKEN_FILE` 或 `AGENT_VIEWER_TOKEN_FILE`，同一角色的文件与环境变量值只能二选一。使用私有普通文件（建议 0600，不支持软链接）。原子替换后新请求使用新令牌，删除文件可立即拒绝后续使用，事件流每 3 秒复核。默认文件缺失时下次启动会重新生成。可选 `AGENT_ADMIN_TOKEN_EXPIRES`、`AGENT_VIEWER_TOKEN_EXPIRES` 使用 RFC3339 绝对时间，未设置则不自动过期。环境变量配置更改后须重启。
- 浏览器会话最长 8 小时，30 分钟无交互请求后失效，事件流不会续期。「系统设置」可结束其他会话、查看和撤销通行密钥。账户安全操作需要当前密码，启用 TOTP 后还需要新的验证码。绑定 TOTP 须在原会话 5 分钟内完成，通行密钥注册须在原会话 2 分钟内完成。
- 认证接口每个来源每分钟最多 15 次、全局 120 次，退出登录除外。默认只认直连地址。仅当反代是唯一可信入口且会覆盖或追加真实客户端地址时，才设置 `AGENT_TRUSTED_PROXY` 为该反代的单个 IP。仅取其最后一个 X-Forwarded-For 地址。认证和管理变更会在本地审计中记录来源 IP，请限制数据库访问。
- 导入 PEM 证书时会核对域名和私钥。自动签发需自行确认 CA 条款后设置 `AGENT_ACME_AGREE=1` 和 `AGENT_ACME_EMAIL`。可通过 `AGENT_DNS_TOKEN` 使用 Cloudflare DNS 验证，否则需保证 ACME 验证端口可用。先保存自动证书，点「检查续签」，签发完成后再分配给实例。控制器每小时检查一次。自动签发仅管理实例证书。
- [OpenAPI](openapi.yaml) 列出管理和订阅接口。API 使用 Bearer 令牌或会话 Cookie。写操作以 JSON 发送当前 Base 版本。`GET /api/events` 返回 SSE，`GET /api/metrics` 返回 Prometheus 指标。配置 `OTEL_EXPORTER_OTLP_ENDPOINT` 可导出配置发布追踪。告警显示在面板及指标中。
- 手动安装使用锁定的上游发布包。自动更新仅适用于控制器本机已安装的核心。设置 `AGENT_AUTO_UPDATE=1`、`AGENT_RELEASE_URL`、`AGENT_RELEASE_KEY` 后每 24 小时检查一次。HTTPS 清单为由 Core、Arch、Version、URL、SHA256、Expires 字段组成的 JSON 数组。**升级发布源时须先添加 Expires 并重新签名**。每项 Expires 为 RFC3339 到期时间。缺少或超过有效期、未知本地版本或未严格升版时不自动安装。仅支持三段十进制稳定版本，如 `1.14.11`。手动安装仍会选择内置固定版本，请提前核对版本。对原始字节的 Ed25519 二进制签名位于同地址追加 `.sig`，公钥采用标准 Base64。仅使用自己信任且实施版本审核的签名源。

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
- 客户端分流测试覆盖参数、授权与失效订阅、规则顺序和原有链接兼容性。设置 `TEST_CORES` 后会用真实 sing-box 校验完整客户端配置；另外设置 `TEST_MIHOMO=/绝对路径/mihomo` 可校验 Mihomo 配置，规则内容使用隔离的本地测试文件。Shadowrocket 仍需在实际 iOS 客户端验证导入及远程规则下载。
- 浏览器测试用独立的空数据目录。安装 Xray 后启动临时控制器，监听 `127.0.0.1:19080`。设置 `AGENT_TEST_DIR` 指向该目录，执行 `node web/smoke.mjs`。使用 Playwright Chromium，可通过 `CHROMIUM_BIN` 指定浏览器。测试会创建账号、实例和虚拟通行密钥。
- 本地验收包含核心启动、VLESS 数据传输、流量统计、故障回滚、9 种 sing-box 出站配置校验、浏览器与容器启动、PostgreSQL 和同机模拟跨节点重连。没有执行公网证书签发、第三方客户端全协议实连、生产负载和 ARM64 实机测试。外部签名发布源由部署方提供。

字体采用 Noto Sans SC，许可见 [OFL](web/OFL-NotoSansSC.txt)。二进制不包含 Xray 或 sing-box，安装时独立获取。
