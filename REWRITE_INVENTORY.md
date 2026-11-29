# 5GPN-X Go 重写功能清单（REWRITE INVENTORY）

> 生成方式：只读通读代码，未运行、构建、测试或修改任何代码。
> 目标：为“把整个项目用 Go 重写，功能与对外接口保持不变”做准备。
> 仓库：`Xiuyixx/5GPN-X`（main 分支），本地路径 `~/workspace/5gpn-x`。
> Go 模块：`github.com/Xiuyixx/5GPN-X`，`go 1.23`；依赖仅 `github.com/miekg/dns v1.1.62`、`github.com/google/uuid v1.6.0`。
> 现状语言占比（用户截图）：Shell 45.1%、Python 39.1%、Go 13.5%、PowerShell 2.3%。

---

## 1. 顶层入口

### 1.1 `install.sh`（779 行，约 32KB）——旧安装器 / 迁移回滚入口 / 运行时 CLI

**双重身份**：既是安装脚本，也是安装后 `5gpn-ctl` 的本体（`services.sh:install_ctl_entrypoint` 把它原样装到 `/opt/5gpn/bin/5gpn-ctl`，并把全部 lib 文件复制到 `/opt/5gpn/bin/lib/`，使 CLI 自包含）。

**启动流程**：

- `bootstrap_install`（子 shell）：把仓库 clone/checkout 到 `/opt/5gpn-source`（校验 commit），再执行其中的 `install.sh`。
- `bootstrap_from_repo_if_needed`：运行时若找不到身边的 lib 模块，回退到 `git clone`（离线主机上会失败——这就是 5gpn-ctl 必须自带 lib 的原因）。
- 无参数 → 全新安装 `main_install`；`--upgrade` → `main_upgrade`；其余参数 → 走 `case` 分发到管理命令。

**安装阶段**（`main_install`，`run_install_step` 逐段执行，失败不自动回滚已完成阶段）：

| 阶段函数 | 内容 |
|---|---|
| `install_stage_environment` | 检查运行环境（OS、内存档位、`LOWMEM`、交换空间） |
| `install_stage_dependencies` | `install_deps`：装系统依赖 + Go 1.22.4（SHA256 锁定） |
| `install_stage_certificate` | `generate_domain` + `install_cert`（certbot standalone，防火墙放行 80） |
| `install_stage_deploy` | 部署网络服务（mosdns / sniproxy / wa-shim / quic-proxy / mihomo / iOS profile / tgbot） |
| `install_stage_finalize` | 启动服务、写 `.installed-commit`、收尾 |

**升级流程**：`main_upgrade`（前置检查 `.domain`、`/etc/mosdns/config.yaml`、quic-proxy 二进制是否存在）→ `upgrade_code`（事务式升级：快照 + 回滚；备份 tar 到 `/var/backups/5gpn/upgrade.*`；分段 `upgrade_stage=mosdns-binary / service-unit / restart-<unit>`）。

**`5gpn-ctl` 全部命令行参数**（见第 4 节完整清单；26 个选项，另加无参数安装）。

**调用的 lib 模块**：`common.sh`、`dns.sh`、`cert.sh`、`services.sh`、`exits.sh`、`rules.sh`、`host-setup.sh`、`uninstall.sh`、`update-rules.sh`、`renew-hook.sh`、`ios-http.py`、`tgbot.py`、`wa-shim.py`、`rules-import.py`、`mihomo-exit-config.py`、`mihomo-router-config.py`、`quic-proxy.go`（源码，随包部署后编译）、`mosdns.yaml.template`、`sniproxy.conf`、`rules-default.conf`。

**环境变量**：`DOMAIN`（必需，DoT 域名）、`EMAIL`（ACME 邮箱）、`REMOTE_DNS`（海外池，默认 `1.1.1.1,8.8.8.8,9.9.9.9`）、`LOCAL_DNS`（国内 4 路竞速池，默认 `101.226.4.6,218.30.118.6,180.76.76.76,119.29.29.29`）、`LOWMEM=1`（强制低内存模式；≤1GB 自动启用）、`MIHOMO_VERSION`（默认 `1.19.28`，覆盖则跳过 SHA256 校验并告警）、`MOSDNS_VERSION`（默认 `5.3.4`，同上）、`TG_BOT_TOKEN`、`TG_ADMIN_IDS`、`TG_STATE_FILE`、`FIREWALL_MODE=preserve`（默认 preserve；另有 auto/managed）、`PGW_TUNING=essential`（默认 essential；另有 performance）、`PGW_KEEP_CATEGORIES`、`PGW_DIRECT_CATEGORIES`、`MIHOMO_MTU`（默认 1400）、`MIHOMO_STACK`（默认 gvisor）。

### 1.2 `go-install.sh`（15 行）——Go runtime 主入口

- 环境变量：`PGW_GO_PREFIX`（安装前缀）、`PGW_GO_CONFIG`（Go 配置路径）、`PGW_GO_OFFSET`（Bot 轮询断点路径）、`PGW_GO_ENABLE`（是否启用服务）。
- 分发：`install | upgrade` → `scripts/install-go-runtime.sh`；`verify` → `scripts/verify-go-migration.sh`。

### 1.3 `scripts/build-go.sh`

- `go build ./cmd/5gpn-go`，产物 `dist/5gpn-go`。

### 1.4 `scripts/install-go-runtime.sh`

- 构建二进制到 `$prefix/bin/5gpn-go`。
- 若无 Go 配置但存在 legacy 规则（`/etc/5gpn/rules.conf`），运行 `5gpn-go migrate` 生成 Go 配置。
- 写 `5gpn-go.service` unit；仅当 `PGW_GO_ENABLE=1` 时才 enable/start。
- 可选 `PGW_GO_CHECK=1` 时做安装后检查。

### 1.5 `scripts/verify-go-migration.sh`

- `go test`、`go vet`、`tests/test_go_runtime_installer.sh`、`bash -n` 检查 build/install 脚本语法。
- grep 禁令：Go 代码不得引用 `tgbot.py`、`mihomo-router-config.py`、`5gpn-mihomo@smart`、`smart.yaml`（即 Go runtime 不得再依赖旧 Python/旧 mihomo smart 实例）。
- `git diff --check`（空白错误检查）。

---

## 2. `lib/` 文件清单

### 2.1 Shell 模块

#### `common.sh`（295 行）——公共基础库

- **用途**：日志、安装日志初始化、步骤执行、OS/内存检测、用户与低内存调优。
- **主要函数**：日志 helpers（`info`/`warn`/`err`）、`init_install_log`（写 `/var/log/5gpn-install.log`）、`run_install_step`、`detect_os`、`detect_memory_profile`、swap 处理、`get_public_ip`、`ensure_proxy_user`（`pxout`）、`ensure_mosdns_user`、`apply_lowmem_go_limits`。
- **读写路径**：`/var/log/5gpn-install.log`；`/opt/5gpn/.install-attempt`、`.upgrade-attempt`。

#### `dns.sh`（389 行）——DNS 上游配置

- **用途**：DNS 上游归一化与渲染、mosdns 配置生成、DoT 域名管理。
- **主要函数**：`configure_dns_upstreams`（REMOTE/LOCAL 上游拆分渲染进 `mosdns.yaml.template` 占位符）、`set_custom_dns`（改上游，带回滚）、`set_dot_domain` / `force_set_dot_domain`（换 DoT 域名；force 版跳过可达性检查）。
- **读写路径**：`/etc/mosdns/config.yaml`、`/etc/mosdns/.remote_dns`、`.local_dns`、`.domain`、`.public_ip`、`.cache_size`；`/etc/mosdns/certs/`。

#### `cert.sh`（300 行）——TLS 证书

- **用途**：域名校验与 DNS 解析、Let's Encrypt 证书申请与续期。
- **主要函数**：`install_cert`（certbot standalone + 防火墙放行 80 的钩子）、`force_renew_cert`、生成 certbot pre/post hook 脚本。
- **读写路径**：`/etc/letsencrypt/`、`/etc/mosdns/certs/`（`renew-hook.sh` 复制过去）；触发 `certbot.timer`。

#### `services.sh`（850 行）——服务安装与编排（最大 Shell 文件）

- **用途**：装全部第三方二进制与服务、生成 iOS 描述文件、装 5gpn-ctl 入口、装 Telegram Bot、启动服务、排程、状态展示。
- **主要函数**：`install_deps`（含 Go 1.22.4，SHA256 锁定）、`install_mosdns_binary`（v5.3.4，SHA256 锁定）、`install_sniproxy`（dlundquist/sniproxy，commit `f8d9a433` 锁定）、`install_whatsapp_shim`、`install_quic_proxy`（编译 `lib/quic-proxy.go`）、`install_mosdns`、`generate_ios_profile` + socket 激活 `5gpn-ios-profile@.service`、`install_ctl_entrypoint`（自包含 5gpn-ctl，见 1.1）、`setup_tgbot`、`start_services`、`setup_schedules`、`show_status`。
- **读写路径**：`/opt/5gpn/bin/`、`/opt/5gpn/www/`（iOS 描述文件静态文件）、`/opt/5gpn/etc/tgbot.env`；systemd：`mosdns`、`sniproxy`、`wa-shim`、`quic-proxy`、`5gpn-tgbot`、`5gpn-ios-profile.socket`。

#### `exits.sh`（788 行）——出口（egress）管理

- **用途**：出口的增删改查、上下线、当前出口切换、出口健康检查、WireGuard 与 sing-box legacy 迁移。
- **主要函数**：`ensure_mihomo`（v1.19.28，SHA256 锁定）、`add_exit` / `del_exit` / `rename_exit` / `set_exit` / `list_exits` / `check_exits`、`exit_up` / `exit_down`、`apply_current_exit`（经 `/usr/local/bin/5gpn-apply-exit.sh`）、`setup_exit_switching`、sing-box legacy 迁移。
- **读写路径**：`/etc/5gpn/exits/`（每个出口一个 `.yaml` mihomo 配置 + `.type` 文件）、`/etc/wireguard/pgw-*.conf`、`/opt/5gpn/etc/current-exit`；systemd：`5gpn-mihomo@.service`（每出口一个实例）、`5gpn-exit.service`。
- **出口命名**：`local`（直出）与 `smart`（智能分流）为保留名；其余 1–16 字符（字母数字/`_`/`-`/中文）。

#### `rules.sh`（412 行）——智能分流规则管理

- **用途**：规则增删改查、规则集、分类→出口策略映射、代理域名覆盖。
- **主要函数**：`routing_lock`（`flock`，锁文件 `/run/lock/5gpn-routing.lock`）、`regen_smart`（生成 mihomo router 配置，带回滚；失败则恢复旧配置）、`set_rules` / `add_rule` / `add_ruleset` / `import_rules`、策略映射 `set_policy` / `del_policy` / `rename_policy` / `show_policy`、`proxy_domain`（双引擎事务：同时写 mosdns override 与 mihomo 规则）、`show_rules`。
- **读写路径**：`/etc/5gpn/rules.conf`、`/etc/5gpn/policy-map.conf`、`/etc/5gpn/rulesets/`、`/etc/mosdns/override-direct.txt`、`/etc/mosdns/override-proxy.txt`、`/etc/mosdns/override-block.txt`。

#### `host-setup.sh`（616 行）——主机网络与防火墙

- **用途**：内核调优、出口流量 nft 标记、防火墙模式、SSH 端口探测、证书 HTTP-01 端口处理、卸载时防火墙清理。
- **主要函数**：sysctl 调优档位 essential/performance、`write_pgw_exit_nft`（egress 标记，供策略路由把代理流量送进 WireGuard 隧道）、防火墙三模式 preserve（默认，不接管）/auto/managed、SSH 端口检测、证书 HTTP-01 端口处理、`firewall_cleanup_on_uninstall`。
- **读写路径**：`/etc/sysctl.d/`、nftables 规则、`/etc/5gpn/`。

#### `uninstall.sh`（57 行）——卸载

- **用途**：`do_uninstall`：停用并禁用全部服务，删除 `/opt/5gpn`、`/etc/mosdns`、`/etc/sniproxy.conf`、全部出口、防火墙清理；**保留** Let's Encrypt 证书与 swapfile。

#### `update-rules.sh`（404 行）——GFWList / ChinaList 更新

- **用途**：下载并解析 GFWList/ChinaList，渲染 mosdns 配置，分段发布（带回滚）。
- **主要函数**：下载 + 解析、从 `mosdns.yaml.template` 渲染 mosdns 配置（上游拆分）、分段发布 + 回滚；模式 `--offline` / `--render-only`。
- **读写路径**：`/etc/mosdns/gfwlist.txt`、`chinalist.txt`、`config.yaml`、`/etc/mosdns/gfwlist-extra-local.txt`；systemd：`update-mosdns-rules.timer`（每周）。

#### `renew-hook.sh`（24 行）——证书续期钩子

- **用途**：certbot 续期后把 LE 证书复制到 `/etc/mosdns/certs/`，重启 mosdns。

### 2.2 Python 模块

#### `tgbot.py`（2765 行）——Telegram 控制 Bot（最大单个文件）

- **用途**：纯 stdlib（urllib）长轮询 Bot，用内联键盘驱动全部 5gpn 管理命令与 systemd 服务。
- **安全模型**：Token 来自环境变量（systemd `EnvironmentFile`，root-only，`/opt/5gpn/etc/tgbot.env`）；仅 `TG_ADMIN_IDS` 内的 chat 可操作，其余一律忽略（`/id` 除外，只返回调用者自己的数字 id）；所有操作映射为固定 argv，永不把用户输入拼进 shell。
- **Bot 命令**：`/id`、`/start`、`/menu`、`/status`、`/exits`、`/rules`；未知命令提示发 `/menu`。
- **内联回调前缀**：`menu:`（main/rules/exits/dot/logs/rules_del/rulesets_del/policy/exits_rename/exits_del）、`act:`（status/status_refresh/ios/update_rules/renew/restart）、`exit:` / `exit_set:` / `exit_test:` / `exit_rename:` / `exit_delete:` / `exitdel:` / `exitren:`、`exit_add`、`exits:check`、`rules:`（show/showrs/builtin/add/add_manual/addset/set）、`raddt:` / `raddo:`（添加规则类型/目标）、`rsadd:`（添加规则集）、`ruledel:` / `rulesetdel:`、`pol:` / `ps:`（分类→出口映射）、`app:` / `appset:`（应用分流）、`dot:`（domain/dns_remote/dns_local/force_domain）、`logs:`、`ios_back:`、`cancel:`。
- **主菜单**：📊 状态、🌐 出口管理、📑 分流管理、🛠️ 5GPN 管理、📱 iOS 二维码。
- **主要函数**：Telegram API 层（`tg`、长轮询 `getUpdates`、连接池分 slot poll/api）、`send` / `edit_message` / `upsert_console`（单气泡 console，菜单/进度/结果都编辑进同一条消息）、`op_status`（系统指标：load、内存、磁盘、conntrack、流量、出口状态、证书到期）、`op_set_exit` / `op_add_exit`（含批量添加、订阅解析、URI 脱敏 `mask_uri_secret`）、`op_del_exit`、`op_rename_exit`、`op_check_exits`、规则操作（`op_show_rules`、`op_add_rule`、`op_add_ruleset`、`op_set_rules`、`op_del_rule_button`、`op_del_ruleset_button`）、策略映射（`op_set_policy`）、应用分流（`APP_CATALOG` 12 个应用：Google、YouTube、ChatGPT、Claude、Gemini、Netflix、Spotify、TikTok、X、Meta、GitHub、Steam；每个有 Telegram 自定义 emoji 图标 id 与 GEOSITE/域名规则）、`op_set_dot_domain` / `op_force_set_dot_domain`、`op_set_dns`、`op_renew_cert`、`op_restart_services`、`op_logs`（可 tail 的服务：mosdns、sniproxy、wa-shim、quic-proxy、5gpn-ios-profile、5gpn-tgbot；重启列表另含 `5gpn-ios-profile.socket`）、`op_ios_send`（发 iOS 描述文件二维码/文件）、`op_update_rules`。
- **读写路径**：管理脚本 `/opt/5gpn/bin/5gpn-ctl`（`MGMT` 环境变量可覆盖）；状态 `/var/lib/5gpn/tgbot-state.json`（`TG_STATE_FILE` 环境变量可覆盖，存 getUpdates offset 与待处理更新，重启后续跑）；`/opt/5gpn/etc/current-exit`、`/etc/5gpn/exits/*.type`、`/etc/mosdns/.domain`、`/etc/mosdns/.cache_size`、`/opt/5gpn/www/`、`/proc/stat`、`/proc/meminfo`、`/proc/net/dev`、`/proc/net/tcp` 等系统指标。

#### `wa-shim.py`（237 行）——WhatsApp 无 SNI 垫片

- **用途**：TCP/443 监听器；只把来自配置客户端 CIDR 的 ED/WA Noise 前缀流量发往 `g.whatsapp.net`，其余原样 replay 到本地 sniproxy 后端（fail-open）。
- **实现**：asyncio；`peek` 读前 8 字节分类（`classify`：`ED`/`WA` 前缀，已知握手头 `45440001`/`57410603`）；`resolve_edge` 用手写 DNS A 查询（`query_a`/`parse_answers`，UDP 直连 resolver）解析 `g.whatsapp.net`，带 60s 缓存，过滤自有 IP 与非全球 IP；`relay` 双向 pipe。
- **环境变量**：`WA_SHIM_LISTEN`（默认 `0.0.0.0`）、`WA_SHIM_PORT`（默认 443）、`WA_SHIM_BACKEND`（默认 `127.0.0.1:8443`）、`WA_SHIM_WA_HOST`（默认 `g.whatsapp.net`）、`WA_SHIM_WA_PORT`（443）、`WA_SHIM_RESOLVER`（默认 `1.1.1.1,8.8.8.8`）、`WA_SHIM_ALLOW_CIDR`（默认 `172.22.0.0/16,127.0.0.0/8`）、`WA_SHIM_SELF_IPS`、`WA_SHIM_PEEK_TIMEOUT`（3s）、`WA_SHIM_CONNECT_TIMEOUT`（8s）、`WA_SHIM_DNS_TTL`（60s）、`WA_SHIM_MAXCONN`（8192）。
- **systemd**：`wa-shim` 服务。

#### `mihomo-exit-config.py`（292 行）——单出口 mihomo TUN 配置生成器

- **用途**：把一条代理分享 URI 转成独立 mihomo TUN 配置（输出 JSON，即合法 YAML 1.2；仅 stdlib）。
- **用法**：`mihomo-exit-config.py <name> <uri>`；环境变量 `PGW_USER` / `PGW_PASS`（覆盖 socks5/http 账号）、`PGW_REMOTE_DNS`、`MIHOMO_MTU`（默认 1400）、`MIHOMO_STACK`（默认 gvisor）。
- **支持的 URI 方案**（13 种）：`ss://`（两种编码形式）、`vmess://`、`trojan://`、`vless://`（含 reality `pbk`/`sid`/`fp`）、`hysteria2://` / `hy2://`、`tuic://`、`anytls://`、`socks5h://` / `socks5://` / `socks://`、`http://` / `https://`。
- **输出结构**：`mode: rule`、`tun`（device `pgw-<name>`，11 字符内直接用名、否则取 sha256 前 11 位；`auto-route/auto-redirect: false`）、单 proxy `out` + `rules: [MATCH,out]`；`remote_dns` 时加 `sniffer`（QUIC/TLS/HTTP 端口嗅探）。

#### `mihomo-router-config.py`（316 行）——智能分流 mihomo TUN 配置生成器

- **用途**：从网关规则文件生成 smart 路由 mihomo 配置（JSON 输出）。
- **用法**：`mihomo-router-config.py <rules-file>`；环境变量 `EXITS_DIR`（默认 `/etc/5gpn/exits`）、`WG_DIR`（默认 `/etc/wireguard`）、`PGW_RULESET_CACHE`（默认 `/etc/5gpn/rulesets`）、`PGW_POLICY_MAP`（默认 `/etc/5gpn/policy-map.conf`）、`PGW_DEFAULT_TARGET`（默认 direct）、`PGW_RULESET_INTERVAL`（默认 86400）、`MIHOMO_MTU`、`MIHOMO_STACK`。
- **规则类型**：`DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `IP-CIDR` / `IP-CIDR6` / `GEOSITE` / `GEOIP` / `RULE-SET` / `RULESET` / `FINAL`（必须最后一行）；目标解析 `target()`：direct/direct-out/dir/local → `DIRECT`，block/reject/reject-drop → `REJECT`，否则查 policy-map 再查出口（`.yaml` 或 `pgw-<name>.conf`，不存在则报错）。
- **规则集**：远程 `.mrs`（MetaCubeX meta-rules-dat 的 geosite/geoip 直链）、远程 text/yaml、本地 `.mrs`（sha256 内容寻址缓存到 rulesets 目录，原子发布 + 内容校验）、本地 classical 文本（解析为 payload JSON 缓存）；不支持 sing-box `.srs`。
- **输出结构**：`tun.device: pgw-smart`、全部引用到的出口 proxies（含 WireGuard 转 proxy，`wg_to_proxy` 解析 wg conf 的 Interface/Peer 段）、`rule-providers`、rules + `MATCH,<final>`；sniffer 常开。

#### `rules-import.py`（175 行）——规则列表导入转换器

- **用途**：把外部规则列表转成网关 smart-routing 规则；输出保留原始**策略组**作为规则的 category（如 AI、Netflix、dir），由 policy-map 在配置生成时再解析到真实出口。
- **用法**：`rules-import.py <rule-list-file>`；stdout 出规则，stderr 出统计与 `CATEGORIES=`（tab 分隔的唯一分类列表）。
- **保留的匹配器**：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、`RULE-SET`、`GEOIP`、`GEOSITE`。
- **丢弃的匹配器**（服务端无意义）：`PROCESS-NAME`、`SRC-IP`、`SRC-PORT`、`DEST-PORT`、`IN-PORT`、`MAC-ADDRESS`、`DEVICE-NAME`、`IP-ASN`、`USER-AGENT`、`SUBNET`、`PROTOCOL`、`CELLULAR-RADIO`、`SSID`。
- **逻辑**：`OR`/`AND` 组扁平化为域名/IP 成员；修饰符（`no-resolve`、`extended-matching`、`dns-failed`、`pre-matching`、`update-interval=`、`interval=`）剥离；`IP-CIDR6` 归一为 `IP-CIDR`；`FINAL` 保留到末尾。
- **分类归一**：`PGW_KEEP_CATEGORIES`（只保留这些分类 distinct，其余折叠）；`PGW_DIRECT_CATEGORIES`（强制 DIRECT，大小写不敏感，优先于 keep）；默认折叠规则：dir/direct/china/lan/domestic → `direct`，含 advert/hijack/privacy/reject/广告/malware → `block`，其余 → `Proxy`；分类名前导 emoji/符号会被剥掉。

#### `ios-http.py`（70 行）——iOS 描述文件 HTTP 服务

- **用途**：inetd 风格、每连接一次调用的 HTTP 响应器，由 systemd socket 激活（`Accept=yes`，stdin/stdout 即 socket）。
- **路由**：`/ios-dot.mobileconfig`（`application/x-apple-aspen-config`）、`/`、`/index.html`；其余 404。静态文件来自 `/opt/5gpn/www/`。
- **systemd**：`5gpn-ios-profile.socket`（:8111）+ `5gpn-ios-profile@.service`。

### 2.3 Go 文件（lib 内）

#### `lib/quic-proxy.go`（695 行）——QUIC SNI 透明代理（已是 Go）

- **用途**：监听 UDP :443，从 QUIC v1 / draft-29 Initial 包提取 SNI，再把 UDP 数据报转发到后端服务器。纯 Go 标准库，无外部依赖。
- **构建/运行**：`go build -o quic-proxy quic-proxy.go`；`./quic-proxy -l :443`。
- **参数**：`-l`（默认 `:443`）、`-idle-timeout`（默认 300s）、`-dns-file`（默认 `/var/lib/5gpn-quic/remote-dns`，仅纯 IP 或 `udp://IP:port`）、`-debug`。
- **实现要点**：Initial 包 AES-GCM 解密（v1 salt `38762cf7…`、draft-29 salt `afbfec28…`）、会话表（按客户端地址，idle 清理）、后端连接复用。
- **systemd**：`quic-proxy` 服务。

### 2.4 模板与配置文件

| 文件 | 用途 |
|---|---|
| `lib/mosdns.yaml.template`（258 行） | mosdns 配置模板；占位符 `__REMOTE_PRIMARY_UPSTREAMS__`、`__REMOTE_SECONDARY_UPSTREAMS__`、`__LOCAL_PRIMARY_UPSTREAMS__`、`__LOCAL_SECONDARY_UPSTREAMS__`、`__CACHE_SIZE__`、`__SERVER_IP__` 由 `dns.sh`/`update-rules.sh` 渲染 |
| `lib/sniproxy.conf`（48 行） | sniproxy 配置模板；占位符 `__SNIPROXY_NAMESERVERS__`；`user pxout`；resolver 强制 `ipv4_only`；HTTP 监听 `0.0.0.0:80`，TLS 监听回环 `127.0.0.1:8443`（wa-shim 的后端）；fallback 表 `.* *:80` / `.* *:443`（任意域名代理到自身端口，无需维护域名表） |
| `lib/rules-default.conf`（13 行） | 内置默认规则：**永远合并在导入规则之前（更高优先级），重装/重导入后保留**；目前只有一条 `RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,Speedtest`（测速端点独立走指定出口）；其中定义的分类会出现在 Bot 的分类→出口映射里 |

---

## 3. 现有 Go 代码

### 3.1 `cmd/5gpn-go/main.go`（280 行）——Go 管理 CLI 与 runtime 入口

**命令**：`run`（同时跑 Bot + DNS + QUIC + WhatsApp，4 个 goroutine）、`run-bot`、`run-dns`、`status`（JSON：final/egress 数/apps 数/rules 数）、`list-exits`、`show-rules`、`set-exit <name|DIRECT>`、`set-app <app-key> <target|DIRECT|->`、`migrate`、`check`（final 非空 + 全部 app 目标合法）、`version`（打印 `5gpn-go dev`）、`help` / `--help` / `-h`。

**配置路径**：`PGW_GO_CONFIG` 环境变量，默认 `/opt/5gpn/etc/5gpn-go.json`；legacy 路径 `PGW_LEGACY_CONF`（默认 `/opt/5gpn/etc`）、`PGW_LEGACY_EXITS`（默认 `/etc/5gpn/exits`）、`PGW_LEGACY_RULES`（默认 `/etc/5gpn/rules.conf`）；Bot 轮询断点 `PGW_GO_OFFSET`，默认 `/var/lib/5gpn/tgbot-go.offset`。

### 3.2 `internal/` 16 个包

| 包 | 职责 | 已覆盖的 Shell/Python 功能 | 缺口 |
|---|---|---|---|
| `apps` | 应用目录：9 个应用（google、youtube、chatgpt、claude、gemini、grok、meta、tiktok、github），每应用含 Telegram 自定义 emoji 图标 id 与核心域名；`Rules(target)` 生成 `DOMAIN-SUFFIX,<domain>,<target>` | tgbot.py `APP_CATALOG` 的子集 | 比 Python 少 netflix、spotify、x、steam，多一个 grok；Python 用 GEOSITE 规则，Go 用域名后缀列表 |
| `bot` | Telegram 控制面：`TelegramClient`（Bot API HTTP 客户端）、`Handler`（`/start`、`/menu`、回调 `menu`/`apps`/`app:`/`app-set:`/`exits`/`exit:`）、`Screen`/`Button` 模型、`OffsetStore`（轮询断点持久化） | tgbot.py 的一小部分：应用分流 + 出口切换 | 只有这两个菜单；缺状态、规则管理、DoT/域名/DNS/证书/日志、iOS 二维码、出口增删改查与健康检查、策略映射、`/id`、`/status`、`/exits`、`/rules` 文本命令 |
| `config` | Go runtime 的持久化配置模型（JSON）：`Config`（egress、bot、dns、quic、whatsapp、rules、rulesets、final、apps、apps_changed）、`EgressConfig`、`BotConfig`、`DNSConfig`、`QUICConfig`、`WhatsAppConfig`、`RuleSetConfig`；`Load`/`Save`（0600、临时文件 + fsync + 原子 rename） | 新的统一配置格式，替代散落的 rules.conf / policy-map.conf / exits/*.yaml / tgbot.env | 只覆盖“迁移安全子集”（注释原话）；未覆盖 mosdns/sniproxy/证书/防火墙/系统调优等配置 |
| `dns` | DoT 服务：`Server`（DoT 监听 + 明文 DNS 监听，TLS 证书加载）、`Forwarder`（miekg/dns 上游转发）；`NormalizeUpstreams`、`Validate` | dns.sh 的“上游归一化”概念；mosdns 的 DoT 监听角色 | **没有** mosdns 的分流管线：无 GFWList/ChinaList、无黑洞合成网关 IP、无 override 域名集、无 AAAA/HTTPS/SVCB 拒绝、无 ECS、无内外客户端区分 |
| `egress` | 出站拨号：`DirectDialer`、`SOCKS5Dialer`（含 socks5 握手）、`Registry`（按名注册/替换/删除/同步 dialer） | exits.sh 的“出口”抽象（拨号层） | 仅 direct + SOCKS5；无 SS/VMess/Trojan/VLESS/Hysteria2/TUIC/AnyTLS/HTTP/WireGuard 拨号器；无 mihomo 实例管理、无健康检查 |
| `ingress` | 入站代理：`TLSProxy`（解析 ClientHello SNI，`ClientHelloSNI`）、`TCPProxy`（通用 TCP 转发，首字节透传） | sniproxy 的 SNI 代理角色、wa-shim 的 fail-open 转发角色（`run` 的 `NativeRelay` 分支用 `TCPProxy` 直连上游） | 无 HTTP 协议解析、无 sniproxy 的 fallback 表语义、无 wa-shim 的 Noise 前缀分类与 DNS 解析 |
| `manage` | 管理器：`Manager`（`Open`/`New`、`Snapshot`、`Decision`、`SetBot`、`AddURI`、`DeleteEgress`、`RenameEgress`、`SetDefault`、`SetApp`）；单状态路径（`Paths`） | exits.sh + rules.sh + tgbot.py 的管理操作子集 | `AddURI` 目前只经 `node.ParseURI`（见下）；无规则增删改、无规则集、无策略映射、无 DNS/域名/证书操作 |
| `migrate` | Legacy 迁移：`LoadLegacy`（读 exits 目录 + current-exit + rules.conf → `config.Config`） | install-go-runtime.sh 的迁移步骤 | 只读 exits/rules/current-exit；不迁移 policy-map、tgbot.env、mosdns 配置、证书、WireGuard 配置 |
| `node` | 代理 URI 解析：`ParseURI` → `EgressConfig` | mihomo-exit-config.py 的解析角色 | **目前仅实现 `ss://`**（`parseSS`）；其余 12 种方案（vmess/trojan/vless/hysteria2/tuic/anytls/socks5/http/https 等）尚未覆盖 |
| `policy` | 策略引擎：`Engine.Match(appKey, domain)` → `Decision`（ALLOW/DIRECT/REJECT/PROXY 语义）、`Default()`（final）、`ValidateTarget` | rules.sh 的 policy-map + mihomo-router-config.py 的 `target()` 解析 | 只做 app 覆盖 + 默认出口；无规则/规则集匹配（那是 `rules`/`ruleset` 包的职责，尚未接线到 `Decision`） |
| `profile` | iOS 描述文件生成：`IOSDoT(domain, publicIP)` | `generate_ios_profile`（services.sh）+ ios-http.py 的文件内容 | 只生成 mobileconfig 内容；无 HTTP 服务、无 socket 激活、无二维码 |
| `quic` | QUIC 进程监管：`Config.Validate`、`Process`（Start/Wait/Stop，拉起外部 `quic-proxy` 二进制） | `install_quic_proxy` 的服务管理角色 | 只是外部进程包装；`lib/quic-proxy.go` 本身已是 Go，无需重写 |
| `rules` | 规则解析与匹配：`Parse`（`DOMAIN`/`DOMAIN-SUFFIX`/`DOMAIN-KEYWORD`/`IP-CIDR`/`IP-CIDR6`）、`Rule.Matches(domain, ip)` | mihomo-router-config.py 的规则解析子集 | 无 GEOSITE/GEOIP/RULE-SET/FINAL 处理；无规则集加载 |
| `ruleset` | 规则集：`DomainSet`（后缀匹配）、`LoadFile`、`Fetch`（HTTP 拉取 + 原子缓存） | mihomo-router-config.py 的本地/远程规则集加载子集 | 只支持域名集合；无 `.mrs` 二进制、无 ipcidr 行为、无 classical 文本解析 |
| `runtime` | 运行时拨号：`Runtime.Dial(appKey, domain, addr)`（policy 决策 → egress dialer；REJECT 则拒绝） | mihomo TUN 的规则匹配 + 出口选择（Go 原生数据面雏形） | 未接线真实入站流量（无 TUN、无透明代理）；只覆盖 app 级决策，未接 rules/ruleset |
| `service` | 服务管理：`ExternalProcess`（Start/Wait/Stop）、`Unit`（生成 `5gpn-go.service` unit 文本） | install-go-runtime.sh 的 unit 生成 | 只生成 5gpn-go 自身的 unit；不管理 mosdns/sniproxy/wa-shim/quic-proxy/mihomo 等外部服务 |
| `whatsapp` | WhatsApp 进程监管：`Config.Validate`、`Process`（拉起外部 `wa-shim` 二进制） | `install_whatsapp_shim` 的服务管理角色 | 只是外部进程包装；`wa-shim.py` 本身尚未用 Go 重写 |

---

## 4. 对外接口清单（重写时必须保持不变）

### 4.1 `5gpn-ctl` 命令行参数（全部）

| 参数 | 功能 |
|---|---|
| （无参数） | 全新安装 |
| `--upgrade` | 升级已部署代码，保留配置/数据 |
| `--status` | 显示服务状态 |
| `--update-rules` | 更新 GFWList/ChinaList 并重载 mosdns |
| `--renew-cert` | 强制续期证书并重载服务 |
| `--set-dot-domain <domain>` | 设置 DoT 域名 |
| `--set-dot-domain-force <domain>` | 强制设置 DoT 域名（跳过检查） |
| `--set-dns <remote-dns> [local-dns]` | 设置 DNS 上游 |
| `--list-exits` | 列出已配置出口及当前激活项 |
| `--check-exits` | 测试各出口上游节点可达性（UP/DOWN） |
| `--add-exit <name> [wg.conf \| proxy-uri]` | 添加出口（WireGuard 配置或代理 URI） |
| `--rename-exit <old> <new>` | 重命名出口 |
| `--set-exit <name\|local\|smart>` | 切换当前出口 |
| `--del-exit <name>` | 删除出口 |
| `--set-rules [file]` | 设置智能分流规则（文件或 stdin） |
| `--show-rules` | 打印当前智能分流规则 |
| `--add-rule <rule>` | 添加一条规则 |
| `--add-ruleset <url\|path> <exit\|category\|direct\|block>` | 添加规则集 |
| `--import-rules <rule-list-file>` | 导入规则列表 |
| `--set-policy <category> <exit\|direct\|block>` | 设置分类→出口映射 |
| `--del-policy <category>` | 删除分类映射 |
| `--rename-policy <old> <new>` | 重命名分类（同步更新规则与映射） |
| `--proxy-domain <domain> <exit\|direct\|block>` | 域名覆盖（双引擎事务） |
| `--show-policy` | 打印分类→目标策略映射 |
| `--setup-tgbot` | 安装/启用 Telegram Bot（用 `TG_BOT_TOKEN` / `TG_ADMIN_IDS`） |
| `--setup-whatsapp` | 安装 WhatsApp 垫片 |
| `--uninstall` | 移除全部已安装组件 |

### 4.2 配置文件格式与路径

| 路径 | 格式 / 内容 |
|---|---|
| `/opt/5gpn/etc/5gpn-go.json` | Go runtime 统一配置（JSON，见 3.2 `config` 包） |
| `/etc/5gpn/rules.conf` | 智能分流规则，每行 `<类型>,<值>,<策略>`；`FINAL,<策略>` 必须最后一行 |
| `/etc/5gpn/policy-map.conf` | 分类→目标映射，每行 `<分类>=<出口\|direct\|block>` |
| `/etc/5gpn/rulesets/` | 规则集缓存（sha256 内容寻址命名） |
| `/etc/5gpn/exits/*.yaml` | 每出口一个 mihomo 配置（JSON 即合法 YAML）；配套 `<name>.type` 文件记协议类型 |
| `/etc/wireguard/pgw-*.conf` | WireGuard 出口配置 |
| `/opt/5gpn/etc/current-exit` | 当前出口名（`local` / `smart` / 出口名） |
| `/etc/mosdns/config.yaml` | mosdns 运行配置（由 `mosdns.yaml.template` 渲染） |
| `/etc/mosdns/gfwlist.txt`、`chinalist.txt` | 域名列表 |
| `/etc/mosdns/override-direct.txt`、`override-proxy.txt`、`override-block.txt` | `--proxy-domain` 覆盖域名集 |
| `/etc/mosdns/.domain`、`.remote_dns`、`.local_dns`、`.public_ip`、`.cache_size` | mosdns 状态小文件 |
| `/etc/mosdns/certs/` | DoT 证书（fullchain.pem / privkey.pem，由 renew-hook 同步） |
| `/etc/sniproxy.conf` | sniproxy 配置（见 2.4） |
| `/opt/5gpn/etc/tgbot.env` | Bot 环境变量（`TG_BOT_TOKEN`、`TG_ADMIN_IDS`、`MGMT`、`TG_STATE_FILE`），0600 |
| `/var/lib/5gpn/tgbot-state.json` | tgbot.py 轮询断点（offset + 待处理更新） |
| `/var/lib/5gpn/tgbot-go.offset` | Go Bot 轮询断点（`PGW_GO_OFFSET` 可覆盖） |
| `/var/lib/5gpn-quic/remote-dns` | quic-proxy 的海外 DNS 配置（纯 IP 或 `udp://IP:port`） |
| `/opt/5gpn/www/` | iOS 描述文件静态文件 |
| `/opt/5gpn/.installed-commit`、`.install-attempt`、`.upgrade-attempt` | 安装/升级标记 |
| `/var/log/5gpn-install.log` | 安装日志 |
| `/var/backups/5gpn/upgrade.*` | 升级备份 tar |
| `/opt/5gpn/bin/5gpn-ctl` + `/opt/5gpn/bin/lib/` | 自包含 CLI 及其全部 lib 副本 |
| `/opt/5gpn-source` | 仓库 checkout（bootstrap 用） |
| `/run/lock/5gpn-routing.lock` | 规则操作 flock 锁 |

### 4.3 systemd 服务名

| 单元 | 作用 |
|---|---|
| `mosdns` | DNS 分流（DoT 853） |
| `sniproxy` | SNI 透明代理（TCP 80 / 回环 8443） |
| `wa-shim` | WhatsApp 无 SNI 垫片（TCP 443） |
| `quic-proxy` | QUIC SNI 透明代理（UDP 443） |
| `5gpn-tgbot` | Telegram Bot |
| `5gpn-mihomo@.service` | 每出口一个 mihomo 实例（含 `smart` 分流实例） |
| `5gpn-exit.service` | 出口切换服务 |
| `5gpn-ios-profile.socket` + `5gpn-ios-profile@.service` | iOS 描述文件 HTTP（:8111，socket 激活） |
| `update-mosdns-rules.timer` | 每周更新 GFWList/ChinaList |
| `certbot.timer` | 证书续期 |
| `5gpn-go.service` | 新 Go runtime（仅 `PGW_GO_ENABLE=1` 时启用） |

### 4.4 端口

| 端口 | 协议 | 范围 | 用途 |
|---|---|---|---|
| 80 | TCP | 公网（ACME 时临时）/ 私网 | HTTP 透明代理 / HTTP-01 验证 |
| 443 | TCP | `172.22.0.0/16` | wa-shim（无 SNI / HTTPS fail-open 到 sniproxy 回环 8443） |
| 443 | UDP | `172.22.0.0/16` | QUIC 透明代理 |
| 853 | TCP | 公网 | DNS over TLS |
| 8111 | TCP | 公网 | iOS 描述文件下载 |
| 8443 | TCP | 回环 | sniproxy TLS 后端 |

默认透明代理客户端网段：`172.22.0.0/16`。

### 4.5 Telegram Bot 命令

- 文本命令：`/id`（返回自己的数字 id，不鉴权）、`/start`、`/menu`、`/status`、`/exits`、`/rules`。
- 内联回调：见 2.2 `tgbot.py` 的回调前缀清单。
- Go Bot（`internal/bot`）目前仅实现 `/start`、`/menu` 与 `menu`/`apps`/`app:`/`app-set:`/`exits`/`exit:` 回调。

### 4.6 iOS 描述文件端点

- `http://<服务器>:8111/ios-dot.mobileconfig`（`application/x-apple-aspen-config`），另有 `/` 与 `/index.html`。
- 由 `5gpn-ios-profile.socket`（:8111）socket 激活 `ios-http.py` 提供。

### 4.7 其他必须保持的外部行为

- 规则语法与语义（类型、FINAL 末尾、分类折叠规则）、policy-map 格式、出口命名规则（保留名 `local`/`smart`）、URI 方案解析结果（mihomo 配置字段名）、mosdns 模板占位符名、sniproxy 配置结构、Telegram 通知文案与按钮布局（Bot 是用户日常操作面）、安装环境变量名（见 1.1）、锁定版本号（mihomo 1.19.28、mosdns 5.3.4、sniproxy commit `f8d9a433`、安装器内 Go 1.22.4）。

---

## 5. 重写映射表

工作量：大 = 核心逻辑复杂或涉及外部协议/数据面；中 = 有明确对应逻辑但需补全；小 = 薄包装或已基本完成。

| 源文件 | 行数 | 对应 Go 包 | 工作量 | 依赖 / 备注 |
|---|---|---|---|---|
| `install.sh` | 779 | 需新建 `internal/install` + `cmd/5gpn-ctl`（或扩展 `cmd/5gpn-go`） | 大 | 依赖全部 lib 模块的 Go 实现；bootstrap/clone、事务升级、回滚是难点 |
| `go-install.sh` | 15 | 已有（入口脚本本身可保留或并入 Go） | 小 | 仅分发逻辑 |
| `scripts/build-go.sh` | — | 已有 | 小 | 已实现 |
| `scripts/install-go-runtime.sh` | — | 需扩展（`internal/service` 的 unit 生成已有雏形） | 中 | 依赖 `migrate` 包补全 |
| `scripts/verify-go-migration.sh` | — | 已有（校验脚本本身保留） | 小 | 随重写推进更新 grep 禁令 |
| `lib/common.sh` | 295 | 需新建 `internal/install` 或 `internal/logx`（日志/步骤/OS 检测） | 中 | 被所有模块依赖，先做 |
| `lib/dns.sh` | 389 | `internal/dns`（扩展）+ `internal/config` | 大 | 需补 mosdns 模板渲染、上游拆分、域名更换与回滚 |
| `lib/cert.sh` | 300 | 需新建 `internal/cert` | 中 | 依赖 certbot CLI 调用、防火墙钩子、renew-hook |
| `lib/services.sh` | 850 | `internal/service`（扩展）+ 需新建 `internal/install` | 大 | 最大 Shell 文件；含二进制安装（SHA256 校验）、iOS 生成、5gpn-ctl 自包含打包、排程 |
| `lib/exits.sh` | 788 | `internal/egress`（扩展）+ `internal/manage`（扩展）+ `internal/node`（扩展） | 大 | 依赖 mihomo 进程管理、WireGuard 解析、健康检查、出口切换事务 |
| `lib/rules.sh` | 412 | `internal/rules` + `internal/ruleset` + `internal/policy` + `internal/manage`（扩展） | 大 | 依赖 flock、mihomo 配置生成与回滚、双引擎事务 |
| `lib/host-setup.sh` | 616 | 需新建 `internal/host`（sysctl/nft/防火墙） | 大 | 依赖 nftables、防火墙三模式、SSH 探测；平台相关性强 |
| `lib/uninstall.sh` | 57 | `internal/install`（卸载子命令） | 小 | 依赖服务清单 |
| `lib/update-rules.sh` | 404 | `internal/ruleset`（扩展）+ `internal/dns` | 中 | 依赖 GFWList/ChinaList 解析、mosdns 渲染、分段发布 |
| `lib/renew-hook.sh` | 24 | `internal/cert`（续期钩子） | 小 | 文件复制 + 服务重启 |
| `lib/tgbot.py` | 2765 | `internal/bot`（大幅扩展）+ `internal/apps` + `internal/manage` | 大 | 最大单个文件；需补全部菜单、op_* 操作、console 编辑、断点续跑、后台任务池 |
| `lib/wa-shim.py` | 237 | 需新建 `internal/whatsapp`（重写 shim 逻辑，现只有进程监管）或 `internal/ingress` | 中 | 依赖手写 DNS、Noise 前缀分类、fail-open relay；已有 Go TCPProxy 可复用部分 |
| `lib/mihomo-exit-config.py` | 292 | `internal/node`（扩展，见 3.2 缺口）+ 需新建 `internal/mihomo`（配置生成） | 大 | 13 种 URI 方案解析是核心；目前 Go 仅支持 ss |
| `lib/mihomo-router-config.py` | 316 | `internal/rules` + `internal/ruleset` + `internal/policy` + 需新建 `internal/mihomo` | 大 | 规则集解析、WireGuard 转 proxy、内容寻址缓存；`verify-go-migration.sh` 明确要求 Go 不再依赖它 |
| `lib/rules-import.py` | 175 | `internal/ruleset` 或需新建 `internal/import` | 中 | 分类折叠规则需原样保留 |
| `lib/ios-http.py` | 70 | `internal/profile`（扩展 HTTP 服务） | 小 | 标准库 HTTP 即可；socket 激活由 systemd 保持 |
| `lib/quic-proxy.go` | 695 | 已是 Go（`internal/quic` 仅做进程监管） | 小 | 无需重写；可考虑移入 `cmd/` 统一构建 |
| `lib/mosdns.yaml.template` | 258 | `internal/dns`（模板渲染，Go `text/template` 或原样嵌入） | 中 | 占位符名必须保持 |
| `lib/sniproxy.conf` | 48 | `internal/ingress`（配置生成）或保留模板 | 小 | 若 sniproxy 被 Go ingress 替代则需重写其语义；否则保留 |
| `lib/rules-default.conf` | 13 | `internal/ruleset`（内嵌默认规则） | 小 | 需保持“永远优先合并”语义 |

### 关键依赖链

1. `common.sh`（日志/OS 检测）→ 所有安装与管理模块。
2. `node`（URI 解析）→ `mihomo-exit-config` → `exits`（出口增删）→ `rules`/`mihomo-router-config`（smart 配置生成）。
3. `rules` + `ruleset` + `policy` → `mihomo-router-config` → `regen_smart` → 出口切换。
4. `dns` + `cert` → DoT 服务可用；`host-setup`（nft/防火墙）→ 透明代理流量进入。
5. `tgbot.py`（Bot）→ `5gpn-ctl`/`manage`（全部管理操作）→ 各模块。
6. 数据面现状：mihomo 仍是实际代理数据面（TUN + 规则匹配 + 出口拨号）；Go `runtime`/`ingress`/`egress` 目前只是雏形，未接线真实流量——**是否用 Go 替代 mihomo 数据面，是重写中最重大的架构决策，需用户定**。

### 已发现的 Go 现状缺口（重写时须补齐）

- `node.ParseURI` 仅支持 `ss://`，其余 12 种 URI 方案未实现。
- `internal/dns` 只有简单上游转发，没有 mosdns 的分流管线（GFWList/ChinaList、黑洞合成、override 集、AAAA/HTTPS 拒绝、ECS、内外客户端区分）。
- `internal/bot` 只有应用分流与出口切换两个菜单，缺状态、规则、DoT、日志、iOS、策略映射等全部其余功能。
- `internal/apps` 比 Python 少 netflix、spotify、x、steam，多 grok；且用域名后缀而非 GEOSITE。
- `internal/egress` 只有 direct + SOCKS5，无其余 11 种出口协议拨号器。
- `internal/migrate` 不迁移 policy-map、tgbot.env、mosdns 配置、证书、WireGuard。
- `internal/rules`/`ruleset`/`policy` 三者尚未接线成完整决策链（`runtime.Dial` 只看 app 覆盖与默认出口）。

---

## 6. 明确不在重写范围

按 README 第 8 行原文：

> 当前主架构：Go runtime（`go-install.sh`）。旧 `install.sh` 仅作为迁移回滚入口，Go-first 安装完成服务器验收后将移除。**Web 面板和广告拦截不属于本次 Go 重构范围。**

即：

- **Web 面板**：不在本次 Go 重构范围（仓库中也无 Web 面板实现——`www/` 只有 iOS 描述文件静态内容；不要新建）。
- **广告拦截**：不在本次 Go 重构范围（现有代码中仅有分类折叠时把含 advert/hijack/privacy/reject/广告/malware 的分类归为 `block`，以及 mosdns 的 `override-block.txt` 拒绝集——这些是现有分流语义的一部分，应保持，但不扩展为广告拦截功能）。

---

## 7. 附：仓库结构速览

```
5GPN-X/
├── install.sh            # 旧安装器 + 5gpn-ctl 本体
├── go-install.sh         # Go runtime 入口
├── scripts/              # build-go.sh / install-go-runtime.sh / verify-go-migration.sh
├── cmd/5gpn-go/          # Go CLI 与 runtime 入口
├── internal/             # apps bot config dns egress ingress manage migrate
│                         # node policy profile quic rules ruleset runtime
│                         # service whatsapp（16 个包）
├── lib/                  # Shell/Python/Go 混合实现（见第 2 节）
│                         # + mosdns.yaml.template / sniproxy.conf / rules-default.conf
├── docs/                 # DEVELOPMENT.md / GUIDE.md / INSTALL.md
└── tests/                # tests/test_go_runtime_installer.sh 等
```
