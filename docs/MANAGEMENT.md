# 日常管理与配置参考

[返回首页](../README.md) · [安装、升级与排障](INSTALL.md)

先用 `sudo /opt/5gpn/bin/5gpn-ctl --status` 检查状态；完整选项用 `5gpn-ctl --help` 查看。以下命令中的域名、出口名和节点链接请换成自己的值。

## 出口管理

全新安装的默认出口为 `local`（本机公网 IP 直出），可由操作员更改。未命中的境外流量走默认出口；自定义规则、应用分流和国内直连永远优先于默认出口。

```bash
# WireGuard：导入你自己准备好的 WireGuard client 配置
sudo /opt/5gpn/bin/5gpn-ctl --add-exit us us.conf

# URI 出口
sudo /opt/5gpn/bin/5gpn-ctl --add-exit jp 'socks5://user:pass@1.2.3.4:1080'
sudo /opt/5gpn/bin/5gpn-ctl --add-exit hk 'ss://2022-blake3-aes-128-gcm:PASSWORD@5.6.7.8:443'

# 切换 / 验证
sudo /opt/5gpn/bin/5gpn-ctl --set-exit hk
curl --interface pgw-hk -4 -s https://api.ipify.org; echo
```

密码含特殊字符时可用多行输入避免 URL 转义：

```bash
printf 'socks5://1.2.3.4:1080
user: myuser
pass: my@p:ss/word
remote-dns: on
' | sudo /opt/5gpn/bin/5gpn-ctl --add-exit jp
```

当前出口记录在 `/opt/5gpn/etc/current-exit`，开机自动恢复。添加出口时会端到端验证节点，失败自动回滚，不会留下一个坏出口。

## 智能分流

单一策略引擎 + 默认出口，没有 `smart` 模式。判定顺序：**内置前置（私网段、`172.22.0.0/16` 自连保护、APNs、DoH 拦截）→ 自定义规则 → 邮件服务器直连 → 应用分流 → 内置修正（国内直连）→ 默认出口**。内置前置规则优先于自定义规则。

规则动作只有四种：`direct`（直连）、`block`（拒绝）、`proxy`（走默认出口）、`proxy:<出口名>`（走指定出口）。规则写在 `/etc/5gpn/rules.conf`，`FINAL` 必须在最后一行：

```bash
cat > rules.conf <<'EOF'
DOMAIN-SUFFIX,google.com,proxy:us
DOMAIN-KEYWORD,netflix,proxy:jp
GEOIP,cn,direct
RULE-SET,telegram,proxy:us
FINAL,proxy
EOF

sudo /opt/5gpn/bin/5gpn-ctl --set-rules rules.conf
```

单独追加规则或规则集（不覆盖整份文件）：

```bash
sudo /opt/5gpn/bin/5gpn-ctl --add-rule 'DOMAIN-SUFFIX,openai.com,proxy:us'
sudo /opt/5gpn/bin/5gpn-ctl --add-ruleset 'https://example.com/openai.list' proxy:us
```

规则类型：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`GEOIP`、`RULE-SET`、`FINAL`。

- `GEOSITE` 已废弃，写了会自动按同名 `RULE-SET` 处理；GEOSITE 的 `.mrs` 二进制形式已废弃，改为按名加载 MetaCubeX 文本 `.list`；RULE-SET 本身仍接受 `.mrs`、YAML 与纯文本格式。
- `GEOIP` 只有 `CN` 有数据，其他国家会报错。
- 规则命中但出口不存在时连接直接丢弃，不回落直连（fail-closed）。
- 改规则、改应用分流、改出口后都会通知网关重载，不用手动重启。

### 应用分流

Bot 里“分流管理 → 应用分流”可以给每个应用一键选目标：默认出口、指定出口、本机直出（DIRECT）或拦截。应用包括 Google、YouTube、ChatGPT、Claude、Gemini、Grok、Netflix、Disney+、Spotify、TikTok、X、Meta、GitHub、Steam。

注意：应用设为 DIRECT 时**不是**手机直连，而是 DoT 返回网关地址、手机连网关、网关从服务器本机直拨，站点看到的是服务器 IP。

### 内置规则集

网关内置两份国内规则集（Loyalsoldier：`direct-list.txt` 域名、`geoip/cn.txt`），每周自动更新，也可手动更新：

```bash
sudo /opt/5gpn/bin/5gpn-ctl --update-rules
```

## Telegram Bot

```bash
sudo /opt/5gpn/bin/5gpn-ctl --setup-tgbot
```

按提示输入 Bot Token 和管理员数字 ID。可先通过 Telegram 的 ID 查询机器人获取自己的 ID；启用后也可向本 Bot 发送 `/id` 核对。不要公开 Token。已有配置会用于后续设置。

命令：`/start` 打开面板、`/menu` 主菜单、`/status` 状态、`/exits` 出口、`/rules` 分流、`/cancel` 取消输入、`/id` 查 ID。

主菜单：📊 状态、🌐 出口管理、📑 分流管理、🛠️ 5GPN 管理、📱 iOS 二维码。5GPN 管理里有更改域名、更改 DNS（国际/国内合在一个入口里）、续期证书、重启服务、**检查更新**。

- **检查更新**：查 GitHub 最新 release，有新版就显示“立即更新”，一点即完成升级并重启网关与 Bot；失败自动回退，更新完 Bot 会发一条完成通知。
- Bot 第一次启动时会主动把操作面板发给每个管理员，不用再找 Bot 打命令。
- 添加出口：🌐 出口 → 添加出口，直接粘贴节点链接（`ss:// vmess:// trojan:// vless:// hysteria2:// tuic:// anytls:// socks5:// http://`），备注会自动作为出口名。
- 轮询进度持久化在 `/var/lib/5gpn/tgbot-state.json`（权限 600），服务重启后从断点继续。被 Telegram 限流（429）时按 `retry_after` 等待，其他轮询失败指数退避（上限 60s）。如需自定义状态文件路径，把 `TG_STATE_FILE` 写入 `/opt/5gpn/etc/tgbot.env` 后重启服务。

## 配置参考

### 关键路径

| 路径 | 说明 |
| --- | --- |
| `/opt/5gpn-source` | 默认固定提交源码目录（与运行数据分离） |
| `/opt/5gpn` | 运行时主目录（`bin/5gpn-ctl`、`bin/5gpn-go`、`bin/sing-box` 等） |
| `/opt/5gpn/etc/5gpn-go.json` | Go 统一配置（`PGW_GO_CONFIG` 可覆盖） |
| `/opt/5gpn/etc/current-exit` | 当前出口 |
| `/opt/5gpn/etc/tgbot.env` | Bot Token 和管理员 ID（权限 600） |
| `/opt/5gpn/etc/sing-box/` | 每出口一个 sing-box 桥配置 |
| `/opt/5gpn/www/` | iOS 描述文件静态文件 |
| `/etc/5gpn/rules.conf` | 智能分流规则（`FINAL` 必须最后一行） |
| `/etc/5gpn/rulesets/` | 规则集缓存（sha256 内容寻址命名） |
| `/var/lib/5gpn/exits/<name>.{type,uri,yaml}` | 每出口一个配置 |
| `/etc/wireguard/pgw-*.conf` | WireGuard 出口配置 |
| `/etc/mosdns/` | DNS 域名列表与状态（`gfwlist.txt`、`chinalist.txt`、域名覆盖、`certs/` 证书等）；**不要删除**，DoT 证书与升级预检都依赖它。目录里的 `config.yaml` 只是渲染残留，没有进程会读它 |
| `/var/lib/5gpn/tgbot-go.offset` | Go Bot 轮询断点（`PGW_GO_OFFSET` 可覆盖） |
| `/opt/5gpn/.installed-commit`、`.install-attempt`、`.upgrade-attempt` | 安装/升级标记 |
| `/var/log/5gpn-install.log` | 安装日志 |
| `/var/backups/5gpn/upgrade.*` | 升级备份 |

### 服务

| 单元 | 作用 |
|---|---|
| `5gpn-go.service` | 主网关：Go DNS（DoT `:853`）、入站网关（TCP `:80`/`:443`）、进程内 QUIC（UDP `:443`） |
| `5gpn-tgbot.service` | Telegram Bot（`5gpn-go run-bot`） |
| `5gpn-ios-profile.socket` + `5gpn-ios-profile@.service` | iOS 描述文件 HTTP（`:8111`，socket 激活） |
| `update-mosdns-rules.timer` + `update-mosdns-rules.service` | 每周日 03:00 更新内置规则集 |
| `certbot.timer` | 证书续期 |
| `5gpn-singbox@.service` | 每出口一个 sing-box SOCKS5 桥实例（`1.14.7`） |

已退役，不再安装或运行：`mosdns`、`sniproxy`、`wa-shim`、`quic-proxy.service`（UDP `:443` 改由 `5gpn-go.service` 进程内提供，没有独立的 QUIC 二进制）、`5gpn-mihomo@.service`、`5gpn-exit.service`。

### 端口

| 端口 | 协议 | 范围 | 用途 |
| --- | --- | --- | --- |
| 80 | TCP | 客户端网段；同时常驻应答 ACME http-01（公网可达） | HTTP 透明代理 / HTTP-01 |
| 443 | TCP | 客户端网段 | HTTPS 透明代理 |
| 443 | UDP | 客户端网段 | QUIC 透明代理 |
| 853 | TCP | 公网 | DNS over TLS |
| 8111 | TCP | 公网 | iOS 描述文件下载 |

### 环境变量

```bash
DOMAIN="dns.example.com"        # DoT 域名（必需）
EMAIL="admin@example.com"       # ACME 邮箱
REMOTE_DNS="1.1.1.1,8.8.8.8,9.9.9.9"     # 国际 DNS，默认 1.1.1.1/8.8.8.8/9.9.9.9
LOCAL_DNS="223.5.5.5,119.29.29.29"       # 国内 DNS，默认 223.5.5.5/119.29.29.29
LOWMEM=1                        # 强制低内存模式（≤1300 MB 自动启用）
TG_BOT_TOKEN="123456:ABC"
TG_ADMIN_IDS="11111111,22222222"
TG_STATE_FILE="/var/lib/5gpn/tgbot-state.json"  # tgbot 轮询断点路径；自定义时写入 tgbot.env
FIREWALL_MODE=preserve          # preserve(默认)/auto/managed，见下方说明
PGW_TUNING=essential            # essential(默认)/performance 内核调优档位
```

旧兼容变量 `DNS_UPSTREAMS`、`OVERSEAS_DNS`、`PRIVATE_OVERSEAS_DNS`、`SNIPROXY_DNS` 等同于 `REMOTE_DNS`。DNS 上游统一使用纯 IP 或 `IP:53`；不接受 DoH/DoT 或其他协议前缀。

### 命令参考

`5gpn-ctl` 全部选项（`5gpn-ctl --help` 为准）：

| 类别 | 选项 |
|---|---|
| 安装 / 升级 | （无参数）全新安装、`--upgrade` |
| 状态 / 规则更新 / 证书 | `--status`、`--update-rules [--offline \| --render-only]`、`--renew-cert` |
| DoT / DNS | `--set-dot-domain <domain>`、`--set-dot-domain-force <domain>`、`--set-dns <remote-dns> [local-dns]` |
| 出口 | `--list-exits`、`--check-exits`、`--add-exit <name> [wg.conf \| proxy-uri]`、`--rename-exit <old> <new>`、`--set-exit <name\|local>`、`--del-exit <name>` |
| 规则 | `--set-rules [file]`、`--show-rules`、`--add-rule <rule>`、`--add-ruleset <url\|path> <exit\|direct\|block>`、`--import-rules <rule-list-file>`、`--proxy-domain <domain> <exit\|direct\|block>` |
| Bot / 诊断 / 卸载 / iOS | `--setup-tgbot`、`--setup-whatsapp`、`--probe <target>`、`--uninstall`、`-ios` |

`--set-policy`、`--del-policy`、`--rename-policy`、`--show-policy` 已随策略映射文件废弃，不再是有效选项。

### 防火墙与内核调优

安装默认**不接管**主机防火墙（`FIREWALL_MODE=preserve`）：只维护项目自己的出口打标规则（`pgw_exit` 表），并提示需要放行的端口，不会覆盖 `/etc/nftables.conf`、不会 `flush ruleset`、不会修改 INPUT 默认策略。

- `FIREWALL_MODE=auto`：在现有防火墙（UFW / firewalld / nftables / iptables）里**增量**放行所需端口，不清空任何已有规则。
- `FIREWALL_MODE=managed`：由项目完整接管 INPUT 防火墙，每次运行安装器都必须显式指定，历史标记不会自动启用。应用前会自动识别并放行**所有检测到的 SSH 端口**（当前会话端口、`sshd -T` 配置、实际监听端口的并集，检测失败才回落 22），校验新规则并备份原有 `/etc/nftables.conf` 到 `/etc/nftables.conf.pgw-backup`。
- 从旧版本升级或重装也默认保持 `preserve`；历史标记不会自动触发 `managed`，避免覆盖用户后来添加的规则。

内核参数同理分档：默认 `PGW_TUNING=essential` 只设置网关必需项（转发、`rp_filter`、可用时启用 BBR）；`PGW_TUNING=performance` 使用旧版激进吞吐调优（大连接表、短超时等）。旧版本升级时沿用 performance，不会悄悄改变内核行为。

## 常见问题

**为什么不返回 IPv6？** 当前透明代理路径按 IPv4 设计；所有来源的 AAAA 均返回 NOERROR/NODATA。这是保留既有行为，不会自动开放 IPv6 绕过代理。

**为什么国内网站直连？** 国内域名由 Go DNS 管线转发到国内 DNS（默认 223.5.5.5 + 119.29.29.29），获得更适合大陆访问的结果。

**如何更新 DNS 规则？**

```bash
sudo /opt/5gpn/bin/5gpn-ctl --update-rules
```

**服务、证书或 DoT 出问题？** 先看 [安装与排障指南](INSTALL.md#5-失败排查)。

**从旧版本升级？** 旧 sing-box 出口的迁移限制：旧 sing-box 服务和二进制会被移除，旧配置备份到 `/var/lib/5gpn/exits/singbox-backup/`。URI 出口需用原节点链接重新 `--add-exit`；`rules.conf` 保留，出口补齐后重新 `--set-rules` / `--set-exit`。当前 WireGuard 出口不受影响。

## 运行原理

- `172.22.0.0/16` 客户端把 DNS/DoT 指向网关。
- Go DNS 管线：国内域名走国内 DNS 返回真实地址直连；其余域名返回网关地址，流量进入 TCP/QUIC 代理；所有来源的 AAAA 查询返回 NOERROR/NODATA。
- 网关接管 `:80`/`:443` TCP 与 `:443` UDP QUIC，peek SNI/Host 还原目标后按单一策略引擎重新拨号；出站由当前出口控制，出口切换基于 `ip rule fwmark` + 独立路由表，只影响代理进程出站，不影响 SSH、DNS、证书续期。
- URI 类出口由锁定版 sing-box 桥接（SOCKS5）提供，网关按单一策略引擎分流，无 TUN。
- `push.apple.com` 及其子域默认返回真实地址，避免 APNs 的 TCP/5223 连接被送到不支持该端口的网关；`push.apple.com` 与 `dns.google` 等内置例外不可被自定义规则或显式 `--proxy-domain` 覆盖。
- Gmail/Googlemail、iCloud 和 Outlook 常用收发服务器默认返回真实 IPv4，由设备直接连接，不经代理节点。
  - 精确匹配 `imap`、`smtp`、`pop` 下的 `gmail.com` / `googlemail.com` 邮件主机（如 `imap.gmail.com`），以及 `imap.mail.me.com`、`smtp.mail.me.com`、`outlook.office365.com`、`smtp-mail.outlook.com`、`smtp.office365.com`。
  - DNS 无法区分端口，同一主机上的 HTTPS 也会直连。其他网页、登录域名和 `m.hotmail.com` 的 ActiveSync 仍按原规则。自定义规则优先。设备所在网络必须能直达服务商；网关不开放邮件端口。
