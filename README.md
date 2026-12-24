# 5GPN-X

服务器端透明代理网关：客户端无需安装代理软件，通过加密 DNS 和服务端分流访问网络。

- 默认透明代理客户端网段：`172.22.0.0/16`
- 当前版本：**1.2.27**（见 [CHANGELOG](CHANGELOG.md)）
- Bot「状态 → 网络质量」：每 10 秒刷新本机统计快照，超过 30 秒标记过期。DNS 上游与 TCP 建连分别取最近最多 512 次，延迟只统计成功样本；缓存命中率与 QUIC 计数自网关启动累计。默认出口注册状态不是端到端连通性证明，可点「诊断」核实具体目标。快照不保存客户端地址或查询域名。TCP 总体和来源包含快速拒绝；出口分项和拨号统计排除失效缓存、回环、非公网与无 IPv6 的快速拒绝。来源按 172.22.0.0/16、公网和其他分类，不代表身份。拨号前的策略拦截不计入；SOCKS 建连成功不代表网页已加载。
- 支持：Ubuntu 20.04+、Debian 11+、RHEL 系 8+、Fedora 39+；`amd64` / `arm64`

> **首次跨内核升级**：旧版 Bot 无法安装 systemd 模板，先用新版 `5gpn-ctl --prepare-mihomo` 预检，详见 [迁移说明](docs/INSTALL.md#首次迁移到-mihomo)。

> 当前架构：全量 Go 实现，单模块、多二进制部署（`5gpn-go` 与 `5gpn-ctl`）。Go 网关直接接管入站流量（TCP/QUIC），Mihomo 只做每出口一个 SOCKS5 协议桥，不用 TUN、不用 mihomo。旧 Shell/Python 实现已退役；`install.sh` 只是下载预构建安装器的一键引导脚本。Web 面板和广告拦截不在本项目范围内。

> [!IMPORTANT]
> 本项目适用于合法的企业专网、定向内网卡、测试和学习场景。它不是通用 VPN，也不会替代客户端网络接入条件。

## 快速开始

### 1. 安装前准备

1. 一台有公网 IPv4 的 Linux 服务器，以 root 运行安装器。
2. 一个域名的 A 记录指向服务器公网 IPv4；Cloudflare 请用“仅 DNS/灰云”。
3. 按需放行端口：公网 TCP `80`（Let's Encrypt 证书验证，网关直接应答 ACME http-01，续期不停服）、公网 TCP `853`（DNS over TLS）、客户端网段 TCP `80/443` 与 UDP `443`（透明代理）、公网 TCP `8111`（iOS 描述文件下载）。
4. 保留云厂商控制台或其他带外入口。默认 `FIREWALL_MODE=preserve`，安装器不接管现有主机防火墙。

最低内存建议 512 MB，推荐 1 GB 以上；低于约 1.3 GB 时自动使用低内存配置。

### 2. 首次安装

一键安装（推荐），不需要事先装 Go：

```bash
curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo bash
```

按提示输入 4 项安装信息（网关域名、证书邮箱、Telegram Bot Token、管理员数字 ID；邮箱、Token、管理员 ID 可留空）。落地节点不在提问里，只接受环境变量 `PGW_NODE`（填了会加为 `node1` 出口）；Bot 也可在装完后用 `5gpn-ctl --setup-tgbot` 配置。详细说明、全部提问与无交互安装见 [docs/INSTALL.md](docs/INSTALL.md)。

手动安装（备选）：

```bash
git clone https://github.com/Xiuyixx/5GPN-X.git /opt/5gpn-source
cd /opt/5gpn-source
go build -o 5gpn-ctl ./cmd/5gpn-ctl
sudo env PGW_COMMIT=$(git rev-parse HEAD) ./5gpn-ctl
```

安装器需要 `PGW_COMMIT`（40 位完整 SHA）来确定安装目标；不设时通过 git 解析 `main`（需联网）。

- 安装日志：`/var/log/5gpn-install.log`
- 源码目录：`/opt/5gpn-source`；运行数据：`/opt/5gpn`

### 3. 客户端接入

- **Android**：设置 → 网络和互联网 → 私人 DNS，填写 DoT 域名。
- **iOS / iPadOS**：扫描 Bot 里“iOS 二维码”生成的二维码，或打开 `http://<你的域名>:8111/ios-dot.mobileconfig`。描述文件名为 `5GPN-X`，仅在蜂窝网络启用 DoT，连接 Wi‑Fi 时自动停用。重新生成：`sudo /opt/5gpn/bin/5gpn-ctl -ios`。
- **Windows / macOS / Linux**：系统 DoT 设置，或用 Stubby / cloudflared 指向域名的 `853` 端口。

## 能力与工作方式

```text
iPhone 蜂窝 DoT ─┐
                 ├─► Go DNS 分流 ─► 国内目标：返回真实地址，客户端直连
Android 私人 DNS ─┘             └► 其他目标：返回网关地址（合成 IP）
                                      │
                         Go 网关接管 :80/:443 TCP、:443 UDP QUIC
                          peek SNI / Host 还原目标，按规则重新拨号
                                      │
                              本机直出 / WireGuard /
                              Mihomo SOCKS5 协议桥（每出口一个）
```

- **加密 DNS**：设备通过 DoT（TCP `853`）连接服务器的原生 Go DNS 分流管线：国内域名返回真实地址直连，其他域名返回网关地址走代理；AAAA 与 HTTPS/SVCB 一律不返回；APNs（`push.apple.com`）返回真实地址，Gmail/Googlemail、iCloud、Outlook 常用收发服务器默认返回真实 IPv4，由设备直连。
- **透明代理**：指定客户端网段的 TCP/QUIC 流量由 Go 网关直接接管：TCP 监听 `:80`/`:443`，peek SNI/Host 还原目标后按域名重新拨号；QUIC 由进程内服务处理 `:443` UDP。不用 TUN，Mihomo 不做二次嗅探（Mihomo 只做协议桥）。
- **多出口**：本机直出、WireGuard，以及 SOCKS5、SS、VMess、Trojan、VLESS、Hysteria2、TUIC、AnyTLS、HTTP 等节点 URI。URI 出口由锁定版 Mihomo `1.19.35`（SHA256 校验）以每出口一个 SOCKS5 桥实例提供。
- **智能分流**：单一策略引擎 + 默认出口。判定顺序：内置前置（私网段、`172.22.0.0/16` 自连保护、APNs、DoH 拦截）→ 自定义规则 → 邮件服务器直连 → 应用分流 → 内置修正（国内直连）→ 默认出口。规则动作只有 `direct` / `block` / `proxy` / `proxy:<出口>`；应用设为 DIRECT 时走网关从服务器本机直拨，站点看到的是服务器 IP。GEOSITE 已废弃，规则集按名加载；GEOIP 只留 CN。
- **Telegram Bot**：状态、出口、分流、域名/DNS、证书、重启、检查更新、iOS 二维码，全部在 Bot 里操作（见下）。
- **低内存适配**：自动减少缓存、构建并发和服务资源占用。

透明代理按 IPv4 设计，DNS 不返回 IPv6 地址。

## Telegram Bot

`/start` 或 `/menu` 打开面板：

| 菜单 | 内容 |
|---|---|
| 📊 状态 | 默认出口、出口数、应用数、规则数、诊断 |
| 🌐 出口管理 | 切换默认出口、添加出口（粘贴节点链接）、检查连通性 |
| 📑 分流管理 | 规则列表、添加/删除规则、应用分流、规则集、更新规则 |
| 🛠️ 5GPN 管理 | 更改域名、更改 DNS（国际/国内）、续期证书、重启服务、**检查更新** |
| 📱 iOS 二维码 | 生成 DoT 描述文件二维码 |

**检查更新**：点开后自动查 GitHub 最新 release，有新版就显示“立即更新”，一点即下载、校验、换二进制并重启网关与 Bot；失败自动回退，更新完 Bot 会发一条完成通知。以后升级都在 Bot 里做。

## 日常管理

`5gpn-ctl` 是 Go 管理 CLI，完整选项见 `5gpn-ctl --help`。常用命令：

```bash
sudo /opt/5gpn/bin/5gpn-ctl --status
sudo /opt/5gpn/bin/5gpn-ctl --update-rules
sudo /opt/5gpn/bin/5gpn-ctl --renew-cert
sudo /opt/5gpn/bin/5gpn-ctl --list-exits
sudo /opt/5gpn/bin/5gpn-ctl --check-exits
sudo /opt/5gpn/bin/5gpn-ctl --set-exit <name|local>
sudo /opt/5gpn/bin/5gpn-ctl --add-exit <name> [wg.conf | proxy-uri]
sudo /opt/5gpn/bin/5gpn-ctl -ios
```

不要直接编辑生成的配置；出口、规则、DNS 和 Bot 优先使用 `5gpn-ctl` 或 Telegram Bot 管理。出口、规则、DNS 的详细说明见 [docs/MANAGEMENT.md](docs/MANAGEMENT.md)。

## 升级与故障排查

```bash
sudo /opt/5gpn/bin/5gpn-ctl --upgrade        # 或在 Bot 里点“检查更新”
sudo systemctl status 5gpn-go 5gpn-tgbot --no-pager -l
sudo journalctl -u 5gpn-go -u 5gpn-tgbot -n 100 --no-pager
sudo tail -n 120 /var/log/5gpn-install.log    # 安装或升级失败时
```

升级保留域名、DNS、出口、规则、证书和 Bot 状态，失败保留备份和日志可重试。完整说明见 [docs/INSTALL.md](docs/INSTALL.md)。

## 文档导航

- [安装、升级与排障](docs/INSTALL.md)
- [日常管理与配置参考](docs/MANAGEMENT.md)
- [项目结构与开发检查](docs/DEVELOPMENT.md)
- [版本变更记录](CHANGELOG.md)

## 安全边界

- Mihomo 使用锁定版本 `1.19.35` 和 SHA256 校验；校验不匹配会中止安装。
- 默认不清空主机防火墙；`FIREWALL_MODE=auto` 仅增量放行，`managed` 才接管 INPUT 防火墙，并会先处理检测到的 SSH 端口。
- Telegram Bot 需要 root 执行服务管理、路由、防火墙和 `/etc` 配置写入；敏感配置文件按 root-only 权限保存。
- 首次安装不是全量原子事务；升级有局部事务与备份保护。请在维护窗口操作并保留带外入口。
- 安装信任 GitHub `main`；固定 SHA 可复现源码，但不等同于发布签名认证。

## 项目结构

```text
cmd/5gpn-ctl/    # Go 管理 CLI，无参数即安装
cmd/5gpn-go/     # Go 网关运行时入口与管理命令
internal/        # 29 个 Go 包：apps bot cert config dataplane/bridge
                 #   dataplane/outbounds dataplane/process dns egress
                 #   fw hint host ingress install logx manage migrate
                 #   node policy probe profile quic rules ruleset
                 #   runtime service trace version whatsapp
docs/            # 安装、管理、开发文档
VERSION          # 项目展示版本（Go 代码内的唯一来源见 internal/version）
```

QUIC 由 `5gpn-go` 进程内提供（`internal/quic`），没有独立的诊断二进制。

Go 代码约 5 万行（`cmd/` + `internal/`，不含测试），模块 `github.com/Xiuyixx/5GPN-X`（Go 1.23），直接依赖仅 `github.com/miekg/dns` 与 `github.com/skip2/go-qrcode`。本地检查：

```bash
go build ./...
go vet ./...
go test ./...
```

## 免责声明

本项目仅用于合法的网络互通、企业专网、测试和学习场景。使用者需自行确认部署和使用行为符合所在地法律法规、云服务商条款及目标网络服务条款。项目不保证在所有网络环境下可用，也不承诺规避封锁、审查或主动探测；因误用、配置错误、服务中断等造成的后果由使用者自行承担。
