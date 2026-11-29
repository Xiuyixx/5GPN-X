# 5GPN-X

服务器端透明代理网关：客户端无需安装代理软件，通过加密 DNS 和服务端分流访问网络。

- 默认透明代理客户端网段：`172.22.0.0/16`
- 项目版本：**1.2.2**（见 [CHANGELOG](CHANGELOG.md)）

> 当前架构：全量 Go 实现，单模块单二进制部署。Go 网关直接接管入站流量（TCP/QUIC），sing-box 只做每出口一个 SOCKS5 协议桥，不用 TUN、不用 mihomo；管理层与安装器全部是 Go（`cmd/5gpn-ctl`、`cmd/5gpn-go`、`internal/`）。旧 `install.sh`、`go-install.sh`、`lib/` 与 `scripts/` 已随 M14 移除；安装入口为 Go `5gpn-ctl`。Web 面板和广告拦截不属于本次 Go 重构范围。
- 支持：Ubuntu 20.04+、Debian 11+、RHEL 系 8+、Fedora 39+；`amd64` / `arm64`

> [!IMPORTANT]
> 本项目适用于合法的企业专网、定向内网卡、测试和学习场景。它不是通用 VPN，也不会替代客户端网络接入条件。

## 快速开始

### 1. 安装前准备

1. 准备一台具有公网 IPv4 的 Linux 服务器，以 root 权限运行安装器。
2. 将一个域名的 A 记录指向服务器公网 IPv4；Cloudflare 请使用“仅 DNS/灰云”。
3. 按需放行端口：
   - 公网 TCP `80`：Let's Encrypt 证书验证（网关直接应答 ACME http-01，续期不停服）
   - 公网 TCP `853`：DNS over TLS（DoT）
   - 客户端网段 TCP `80/443`、UDP `443`：透明代理
   - 公网或可访问范围 TCP `8111`：iOS 描述文件下载
4. 保留云厂商控制台或其他带外入口。默认 `FIREWALL_MODE=preserve`，安装器不会接管现有主机防火墙。

最低内存为 512 MB，推荐 1 GB 以上；低于约 1 GB 时会自动使用低内存配置。

### 2. 首次安装

一键安装（推荐）：单条命令完成安装，不需要事先装 Go。脚本从 GitHub Release 下载预构建的 `5gpn-ctl` 做启动器并校验 SHA256，再把同版本的源码拉到 `/opt/5gpn-source`，随后由安装器自己装 Go 工具链、从源码构建 `5gpn-go` 并完成安装（五阶段：环境、依赖、证书、部署、收尾）：

```bash
curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo bash
```

执行后按提示在终端输入安装信息（即使通过管道运行也会在终端提问）。每个问题都是一块独立内容：先显示步骤编号（如 `[1/5]`）和说明，再显示 `>` 让你输入，问题和输入不在同一行；每答一项都会确认一次，留空的可选项会明确显示“未填”；最后显示汇总，按回车开始安装：
- **网关域名**（必填，需已 A 记录指向本机；脚本会先校验解析，解析到别的 IP 时会问是否继续）
- **证书邮箱**（可留空，用于接收证书到期提醒；不填则用 `admin@域名`）
- **落地节点链接**（可留空，装完后也可在 Bot 里添加；填了会加为 `node1` 出口，默认出口仍为本机直出）
- **Telegram Bot Token**（可留空，装完后也可在 Bot 里配置；输入时不显示，只显示“已填写（已隐藏）”）
- **Telegram 数字 ID**（只有填了 Bot Token 时才问，多个用英文逗号分隔；这是你的 Telegram 数字 ID，不是用户名，给 @userinfobot 发 `/id` 即可获取。填了 Token 但没填 ID 时会重新问，并明确问你是否确认跳过 Bot 配置）

已在环境变量里提供的值不会再问。无交互安装请在 `sudo` 后提供（至少 `DOMAIN`）：

```bash
curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo DOMAIN=dns.example.com EMAIL=admin@example.com bash
```

脚本固定安装 Release `v1.2.2`（见 `install.sh` 顶部的 `VERSION` 与 `COMMIT`，发新版时一起改）。已安装的服务器上重复执行会拒绝并提示用 `sudo /opt/5gpn/bin/5gpn-ctl --upgrade` 升级；首次安装失败后重跑即可重试。

手动安装（备选）：把仓库检出到源码目录（默认 `/opt/5gpn-source`），构建 Go 管理 CLI 后无参数运行即安装：

```bash
git clone https://github.com/Xiuyixx/5GPN-X.git /opt/5gpn-source
cd /opt/5gpn-source
go build -o 5gpn-ctl ./cmd/5gpn-ctl
sudo ./5gpn-ctl
```

按提示输入域名；证书邮箱可通过 `EMAIL` 设置。直接在终端运行 `./5gpn-ctl` 时，未设 `DOMAIN` 会在终端提示输入（安装器从标准输入读取；管道输入 EOF 时直接报 DOMAIN 缺失，不会空转）。落地节点（`PGW_NODE`）、Bot Token（`TG_BOT_TOKEN`）与管理员 ID（`TG_ADMIN_IDS`）同样可通过环境变量提供。

```bash
sudo env DOMAIN=dns.example.com EMAIL=admin@example.com ./5gpn-ctl
```

安装器在服务器上从源码构建 `5gpn-go`、`5gpn-ctl` 与 `quic-proxy`（Go 工具链 1.23.12 由安装器安装，`go.mod` 要求 Go 1.23）。旧的一键管道 `curl .../install.sh | sudo bash` 已退役为安装入口，不要再用它安装——上面的一键命令是新的 Go 时代安装器，与旧 Shell 安装器无关。

- 安装日志：`/var/log/5gpn-install.log`
- 源码目录：`/opt/5gpn-source`
- 运行数据：`/opt/5gpn`

> 环境变量必须写在命令的 `sudo env ...` 中。

### 3. 客户端接入

- **Android**：设置 → 网络和互联网 → 私人 DNS，填写 DoT 域名。
- **iOS / iPadOS**：扫描安装时生成的二维码，或打开：
  `http://<你的域名>:8111/ios-dot.mobileconfig`
  描述文件名为 `5GPN-X`，仅在蜂窝网络启用 DoT，连接 Wi‑Fi 时自动停用。重新生成：
  `sudo /opt/5gpn/bin/5gpn-ctl -ios`。
- **Windows / macOS / Linux**：系统 DoT 设置，或使用 Stubby / cloudflared 指向域名的 `853` 端口。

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
                              sing-box SOCKS5 协议桥（每出口一个）
```

- **加密 DNS**：设备通过 DoT（TCP `853`）连接服务器的原生 Go DNS 分流管线。分流语义与旧 mosdns 模板一致：GFWList / ChinaList、域名覆盖集（direct / proxy / block）、AAAA 与 HTTPS/SVCB 拒绝、APNs 与 Gmail 邮件主机名返回真实地址、国内域名优先使用国内 DNS。
- **透明代理**：指定客户端网段的 TCP / QUIC 流量由 Go 网关直接接管：TCP 监听 `:80`/`:443`，peek SNI / Host 还原目标后按域名重新拨号；QUIC 由进程内 `internal/quic` 服务处理 `:443` UDP。不用 TUN，不 sniff 规则（sing-box 只做协议桥）。
- **多出口**：支持本机直出、WireGuard，以及 SOCKS5、SS、VMess、Trojan、VLESS、Hysteria2、TUIC、AnyTLS、HTTP 等节点 URI（`internal/node` 解析全部 13 种方案）。URI 出口由锁定版 sing-box `1.14.5`（SHA256 校验）以每出口一个 SOCKS5 桥实例提供，不再使用 mihomo。
- **智能分流**：按域名、IP、规则集或策略分类选择出口；规则语法与旧版一致（`FINAL` 必须位于末尾）。应用快捷分流覆盖 Google、YouTube、ChatGPT、Claude、Gemini、Netflix、Spotify、TikTok、X、Meta、GitHub、Steam，可快速选择默认出口、指定出口、手机直连或拦截。
- **Telegram Bot**：查看状态、切换出口、管理规则和 DNS、生成 iOS 二维码（状态、出口、分流、DoT、策略、应用、日志等全部菜单均已由 Go 实现）。
- **邮件兼容**：Gmail/Googlemail 的 IMAP、SMTP、POP 主机名保持真实地址，避免邮件端口被错误送入 Web 代理。
- **低内存适配**：自动减少缓存、构建并发和服务资源占用。

当前透明代理按 IPv4 设计，DNS 不返回 IPv6 地址；其他来源可使用 DNS，但不会自动获得透明代理能力。

## 日常管理

`5gpn-ctl` 是 Go 管理 CLI（`cmd/5gpn-ctl`），共 26 个 `--` 选项（另加 `-ios` 与无参数安装），与旧版一一对应：

```bash
sudo /opt/5gpn/bin/5gpn-ctl --status
sudo /opt/5gpn/bin/5gpn-ctl --update-rules
sudo /opt/5gpn/bin/5gpn-ctl --renew-cert
sudo /opt/5gpn/bin/5gpn-ctl -ios
sudo /opt/5gpn/bin/5gpn-ctl --list-exits
sudo /opt/5gpn/bin/5gpn-ctl --check-exits
sudo /opt/5gpn/bin/5gpn-ctl --setup-tgbot
sudo /opt/5gpn/bin/5gpn-ctl --uninstall
```

全部选项：

| 类别 | 选项 |
|---|---|
| 安装 / 升级 | （无参数）全新安装、`--upgrade` |
| 状态 / 规则更新 / 证书 | `--status`、`--update-rules [--offline \| --render-only]`、`--renew-cert` |
| DoT / DNS | `--set-dot-domain <domain>`、`--set-dot-domain-force <domain>`、`--set-dns <remote-dns> [local-dns]` |
| 出口 | `--list-exits`、`--check-exits`、`--add-exit <name> [wg.conf \| proxy-uri]`、`--rename-exit <old> <new>`、`--set-exit <name\|local\|smart>`、`--del-exit <name>` |
| 规则 / 策略 | `--set-rules [file]`、`--show-rules`、`--add-rule <rule>`、`--add-ruleset <url\|path> <exit\|category\|direct\|block>`、`--import-rules <rule-list-file>`、`--set-policy <category> <exit\|direct\|block>`、`--del-policy <category>`、`--rename-policy <old> <new>`、`--proxy-domain <domain> <exit\|direct\|block>`、`--show-policy` |
| Bot / 垫片 / 卸载 / iOS | `--setup-tgbot`、`--setup-whatsapp`、`--uninstall`、`-ios` |

常用配置命令：

```bash
sudo /opt/5gpn/bin/5gpn-ctl --set-dot-domain dns.example.com
sudo /opt/5gpn/bin/5gpn-ctl --set-dns "1.1.1.1 8.8.8.8" "223.5.5.5 119.29.29.29"
```

不要直接编辑生成的配置；出口、规则、DNS 和 Bot 优先使用 `5gpn-ctl` 或 Telegram Bot 管理。

### 行为裁决（M14）

- **D30**：改规则或策略映射后，只有当前出口是 `smart` 且 `5gpn-go.service` 正在运行时，才重启 `5gpn-go.service` 使新规则生效；否则只保存，不重启。
- **D23（fail-closed）**：规则命中但分类无法解析为出口时，该连接直接丢弃，绝不回落到 DIRECT 直连。
- **证书续期**：网关在 `:80` 直接应答 ACME http-01 挑战，续期不需要停服、不需要 certbot standalone 临时占用 80 端口。

### 5gpn-go 运行时命令

```bash
sudo /opt/5gpn/bin/5gpn-go run            # 完整网关：Bot + DNS + 入站网关 + QUIC
sudo /opt/5gpn/bin/5gpn-go run-bot        # 仅 Telegram Bot
sudo /opt/5gpn/bin/5gpn-go run-dns        # 仅 DoT/DNS 服务
sudo /opt/5gpn/bin/5gpn-go status         # JSON：默认出口、出口数、应用数、规则数
sudo /opt/5gpn/bin/5gpn-go list-exits
sudo /opt/5gpn/bin/5gpn-go show-rules
sudo /opt/5gpn/bin/5gpn-go set-exit <name|DIRECT>
sudo /opt/5gpn/bin/5gpn-go set-app <app-key> <target|DIRECT|->
sudo /opt/5gpn/bin/5gpn-go migrate        # 旧配置迁移到 5gpn-go.json
sudo /opt/5gpn/bin/5gpn-go check
sudo /opt/5gpn/bin/5gpn-go version        # 打印 5gpn-go <版本>
```

配置路径由 `PGW_GO_CONFIG` 指定，默认 `/opt/5gpn/etc/5gpn-go.json`；Bot 轮询断点由 `PGW_GO_OFFSET` 指定，默认 `/var/lib/5gpn/tgbot-go.offset`。

## 配置路径

| 路径 | 内容 |
|---|---|
| `/opt/5gpn/etc/5gpn-go.json` | Go 统一配置（JSON；`PGW_GO_CONFIG` 可覆盖） |
| `/opt/5gpn/etc/current-exit` | 当前出口名（`local` / `smart` / 出口名） |
| `/opt/5gpn/etc/tgbot.env` | Bot 环境变量（`TG_BOT_TOKEN`、`TG_ADMIN_IDS`），0600 |
| `/opt/5gpn/etc/sing-box/` | 每出口一个 sing-box 桥配置 |
| `/opt/5gpn/bin/` | `5gpn-go`、`5gpn-ctl`、`quic-proxy`（诊断工具）、`sing-box` |
| `/opt/5gpn/www/` | iOS 描述文件静态文件 |
| `/etc/5gpn/rules.conf` | 智能分流规则（兼容旧格式；`FINAL` 必须最后一行） |
| `/etc/5gpn/policy-map.conf` | 分类→目标映射 |
| `/etc/5gpn/rulesets/` | 规则集缓存（sha256 内容寻址命名） |
| `/var/lib/5gpn/exits/<name>.{type,uri,yaml}` | 每出口一个配置 |
| `/etc/wireguard/pgw-*.conf` | WireGuard 出口配置 |
| `/etc/mosdns/` | DNS 域名列表与状态：`gfwlist.txt`、`chinalist.txt`、`override-direct.txt`、`override-proxy.txt`、`override-block.txt`、`.domain`、`.remote_dns`、`.local_dns`、`.public_ip`、`.cache_size`，证书在 `certs/` |
| `/var/lib/5gpn/tgbot-go.offset` | Go Bot 轮询断点（`PGW_GO_OFFSET` 可覆盖） |
| `/var/lib/5gpn-quic/remote-dns` | QUIC 代理的海外 DNS 配置 |
| `/opt/5gpn/.installed-commit`、`.install-attempt`、`.upgrade-attempt` | 安装/升级标记 |
| `/var/log/5gpn-install.log` | 安装日志 |
| `/var/backups/5gpn/upgrade.*` | 升级备份 |

## 服务

| 单元 | 作用 |
|---|---|
| `5gpn-go.service` | 主网关：Go DNS（DoT `:853`）、入站网关（TCP `:80`/`:443`）、进程内 QUIC（UDP `:443`） |
| `5gpn-tgbot.service` | Telegram Bot（`5gpn-go run-bot`） |
| `5gpn-ios-profile.socket` + `5gpn-ios-profile@.service` | iOS 描述文件 HTTP（`:8111`，socket 激活） |
| `update-mosdns-rules.timer` + `update-mosdns-rules.service` | 每周日 03:00 更新 GFWList/ChinaList |
| `certbot.timer` | 证书续期 |
| `5gpn-singbox@.service` | 每出口一个 sing-box SOCKS5 桥实例（`1.14.5`） |

已退役，不再安装或运行：`mosdns`、`sniproxy`、`wa-shim`、`quic-proxy.service`（UDP `:443` 改由 `5gpn-go.service` 进程内提供；`cmd/quic-proxy` 二进制保留作诊断工具）、`5gpn-mihomo@.service`、`5gpn-exit.service`。

## 升级与故障排查

### 升级

重复执行安装命令即可（`sudo /opt/5gpn/bin/5gpn-ctl --upgrade`；源码目录重新构建后也可运行 `sudo ./5gpn-ctl --upgrade`）。安装器会根据完整 Git commit 自动判断首次安装、升级或当前版本：

- 保留域名、DNS、出口、规则、证书和 Bot 状态。
- 升级前在 `/var/backups/5gpn/upgrade.*` 保存 root-only 备份。
- 只重启升级前已经运行的服务，不会擅自启用停用的可选服务。
- 失败会保留 `.install-attempt`、`.upgrade-attempt`、备份和日志，修复后可重试。

固定到已审核提交：

```bash
sudo env PGW_COMMIT=<40位完整SHA> /opt/5gpn/bin/5gpn-ctl --upgrade
```

### 安装或升级失败

```bash
sudo tail -n 120 /var/log/5gpn-install.log
sudo find /var/backups/5gpn -maxdepth 2 -type f -name '*.log' -print
sudo systemctl --failed --no-legend
```

### 服务状态与日志

```bash
sudo systemctl status 5gpn-go 5gpn-tgbot --no-pager -l
sudo journalctl -u 5gpn-go -u 5gpn-tgbot -n 100 --no-pager
```

如果所有域名都解析失败，先检查 `5gpn-go`、TCP `853`、证书和域名解析；如果只有部分域名异常，先运行 `--update-rules`。证书签发还要求域名 A 记录正确且公网 TCP `80` 可达。

更完整的安装、升级和恢复说明见 [docs/INSTALL.md](docs/INSTALL.md)。

## 文档导航

- [安装、升级与排障](docs/INSTALL.md)
- [日常管理与配置参考](docs/GUIDE.md)
- [项目结构与开发检查](docs/DEVELOPMENT.md)
- [版本变更记录](CHANGELOG.md)

## 安全边界

- sing-box 使用锁定版本 `1.14.5` 和 SHA256 校验；校验不匹配会中止安装。mihomo（`1.19.28`）与 mosdns（`5.3.4`）的旧锁定版本仅作兼容解析，不再下载或安装。
- Go 组件使用固定来源/版本；修改依赖版本必须同步核验摘要。
- Certbot 优先使用系统包；遇到 Python 依赖不兼容时停止并提示修复，不以 root 无约束升级 pip。
- 默认不清空主机防火墙；`FIREWALL_MODE=auto` 仅增量放行，`managed` 才接管 INPUT 防火墙，并会先处理检测到的 SSH 端口。
- Telegram Bot 需要 root 执行服务管理、路由、防火墙和 `/etc` 配置写入；敏感配置文件按 root-only 权限保存。
- 首次安装不是全量原子事务；升级有局部事务与备份保护。请在维护窗口操作并保留带外入口。
- 安装信任 GitHub `main`；固定 SHA 可复现源码，但不等同于发布签名认证。

## 项目结构

```text
cmd/5gpn-ctl/    # Go 管理 CLI（26 个选项），无参数即安装
cmd/5gpn-go/     # Go 网关运行时入口与管理命令
cmd/quic-proxy/  # QUIC 诊断工具（原 lib/quic-proxy.go）
internal/        # 24 个 Go 包：apps bot cert config dataplane dns egress hint
                 #   host ingress install logx manage migrate node policy
                 #   profile quic rules ruleset runtime service whatsapp
docs/            # 安装、管理、开发文档
tests/           # Go 回归测试
VERSION          # 项目展示版本（Go 代码内的唯一来源见 internal/version）
```

Go 代码约 3.7 万行（`cmd/` + `internal/`，不含测试），模块 `github.com/Xiuyixx/5GPN-X`（Go 1.23），依赖仅 `github.com/miekg/dns`、`github.com/google/uuid`、`github.com/skip2/go-qrcode`。本地检查：

```bash
go build ./...
go vet ./...
go test ./...
```

## 免责声明

本项目仅用于合法的网络互通、企业专网、测试和学习场景。使用者需自行确认部署和使用行为符合所在地法律法规、云服务商条款及目标网络服务条款。项目不保证在所有网络环境下可用，也不承诺规避封锁、审查或主动探测；因误用、配置错误、服务中断等造成的后果由使用者自行承担。
