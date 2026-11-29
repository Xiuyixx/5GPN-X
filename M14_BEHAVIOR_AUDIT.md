# M14 行为对照审计报告

- 审计日期：2026-11-28
- 审计范围：Go 重写（管理层 12 模块 + M13 数据面路线 ii + M12 安装器与 5gpn-ctl）对照旧 Shell/Python 实现
- 依据：`REWRITE_INVENTORY.md`（417 行清单）、`REWRITE_PLAN.md` §11（路线 ii 决策）、`DATAPLANE_SPIKE.md`、`NEXT_ALIGNMENT.md`；旧实现：`install.sh`、`lib/`、`scripts/`、`tests/`（只读，未执行任何旧脚本）
- 工作目录：`~/workspace/5gpn-x`，Go 模块 `github.com/Xiuyixx/5GPN-X`，`go 1.23`，工具链 `~/workspace/.tools/go/bin`（go1.26.0）
- 结论先行：**26 个 5gpn-ctl 选项全部存在、参数形状一致；mosdns 模板逐字节一致；Bot 菜单文案/回调逐字一致（除已知待重设计的服务列表）；但发现 1 个严重遗漏（D21：规则集规则在实时网关不接线）与 5 个待修缺口（D04/D07/D10/D16/D22/D28），其余 23 项为有意变更或措辞遗留。共登记差异 29 项（见 §7）。**

## 0. 方法与基线

- 对照方法：逐项通读 Go 代码与旧实现对应代码，`diff` 生成的配置文件，`grep` 统计回调/文案字面量，`go test` 验证关键判定。未执行任何旧 Shell/Python 脚本；未推送 GitHub；未修改任何现有文件与代码（本报告与新增审计测试除外）。
- 新增审计测试：`internal/policy/m14_behavior_audit_test.go`（新文件，6 个测试，见 §4.6），以清单规则样例验证判定链。
- 基线测试（2026-11-28 本次运行，`go test ./...`）：
  - 全部通过，除已知沙箱失败 `cmd/quic-proxy TestConfiguredDNS`（`lookup routing-test.invalid: i/o timeout`，需真实 DNS，见 §8）。
  - 新增 6 个 M14 测试全部通过：`TestM14InventoryRuleDecisions`、`TestM14DefaultRulesAreFirst`、`TestM14ResolveTargetMatchesRouterConfig`、`TestM14FinalMustBeLast`、`TestM14UnresolvableCategory`、`TestM14AppOverrideAfterRules`。
  - `go vet ./internal/policy/` 通过；`gofmt` 干净。
- 既有 golden 测试已覆盖的对照点（本次复核为通过状态，未重写）：`internal/dns/render_test.go:TestEmbeddedTemplateMatchesLib`（模板与 lib 逐字节一致）、`internal/bot/model_test.go`（主菜单/规则菜单/DoT 菜单/出口菜单/服务菜单/规则类型/策略菜单/应用菜单 golden）、`internal/ingress/sniproxy_test.go:TestRenderConfig`（sniproxy 渲染子串）、`internal/manage/exits_test.go:TestCheckExits/TestListExits`（UP/DOWN 与列表格式）。

---

## 1. 5gpn-ctl 26 个选项对照

旧基准：`install.sh:670-779` 的 `case "${1:-}"` 分发 + `install.sh:305-365` 的 `usage()`；Go：`cmd/5gpn-ctl/cli.go`（分发 `Run`，`usageText`）+ `cmd/5gpn-ctl/{dns,exits,rules,services,updater,uninstall}.go` + `internal/install`。

### 1.1 逐项表

| # | 选项 | 旧行为 | Go 行为 | 结论 |
|---|---|---|---|---|
| 0 | （无参数） | 全新安装 `main_install` | `cmdInstall` → `internal/install.Installer.Install`，五阶段与旧一致（见 §1.2） | 一致 |
| 1 | `--upgrade` | `main_upgrade`（事务备份 `/var/backups/5gpn/upgrade.*`） | `cmdUpgrade` → `Installer.Upgrade`；备份/回滚在 `internal/install/{transaction,upgrade,backup}.go` | 一致（备份路径与阶段名已在 installer 测试覆盖） |
| 2 | `--status` | `show_status`（`lib/services.sh:815`）：mosdns/sniproxy/wa-shim/quic-proxy + ios socket + tgbot（若装）+ Domain/Public IP/Egress exit/Mem profile | `cmd/5gpn-ctl/services.go:cmdStatus` + `internal/service/status.go:FormatStatusReport`：布局/边框/颜色码/措辞逐行一致；服务行改为 `5gpn-go.service` + `quic-proxy.service` + ios socket + tgbot | **差异 D04、D05** |
| 3 | `--update-rules` | 执行 `/usr/local/bin/update-mosdns-rules.sh`（`lib/update-rules.sh`，支持 `--offline` / `--render-only` 模式，`update-rules.sh:304`） | `cmd/5gpn-ctl/updater.go:defaultUpdateRules`：在线拉取 GFWList/ChinaList 并写盘重载；**CLI 不暴露 `--offline`/`--render-only`** | **差异 D07** |
| 4 | `--renew-cert` | `force_renew_cert`（`lib/cert.sh`） | `internal/cert/cert.go:431 ForceRenew`；`CertbotRenewArgs`（`:216`）逐字还原 certbot argv | 一致；另见 §1.3（ACME 由网关 :80 应答，为有意改进） |
| 5 | `--set-dot-domain <domain>` | `set_dot_domain`（`lib/dns.sh`，先发证再换域） | `internal/dns/manage.go:476 SetDoTDomain` | 一致 |
| 6 | `--set-dot-domain-force <domain>` | `force_set_dot_domain`（跳过检查） | `internal/dns/manage.go:484 ForceSetDoTDomain`；CLI 完成后打印警告“未发新证，之后跑 --renew-cert” | 一致（警告为新增提示） |
| 7 | `--set-dns <remote> [local]` | `set_custom_dns $2 $3 $4`；函数只读 `$1/$2`，`$4` 静默忽略（`lib/dns.sh:194-199`） | `internal/dns/manage.go:243 SetCustomDNS`：同一组状态文件（`.remote_dns/.local_dns/.overseas_dns/.overseas_private_dns/.overseas_public_dns/.sniproxy_dns`，双目录）+ sniproxy nameserver 重写 + QUIC remote-dns 快照 + 回滚；**第 3 个参数直接报 usage 错误** | 行为一致，**差异 D03**（参数校验收紧） |
| 8 | `--list-exits` | `list_exits`（`lib/exits.sh`）：边框/`Egress Exits`/local 行/`  %-12s %-11s %s link=%s` + ` *` | `cmd/5gpn-ctl/exits.go:cmdListExits`：同一格式串；`link=` 由 `ip link show pgw-<iface>` 改为“桥实例运行中” | 格式一致；link 语义随架构变（见 D17） |
| 9 | `--check-exits` | `check_exits`：每行 `  <name>  <host:port>  <state>`，跳过 router；`exit_probe_state` 为 TCP 探测 | `cmdCheckExits` + `internal/manage/exits.go:1308 CheckExits` + `FormatCheckResults`（`exits.go:203` 同一格式串 `"  %s  %s  %s\n"`）；有桥实例时改走桥内 SOCKS5 端到端探测（TCP + :443 TLS 握手），否则直连端点探测；状态词 UP/DOWN/TIMEOUT/DNS_ERROR/UNKNOWN/UDP_UNTESTED 不变 | 一致（探测路径按路线 ii 升级，有意） |
| 10 | `--add-exit <name> [wg.conf\|proxy-uri]` | `add_exit`：WG 配置或 13 种 URI；缺参时粘贴输入（Ctrl-D 结束） | `cmdAddExit`：同一粘贴流程；URI 经 `internal/node.ParseURI`（13 种全覆盖）+ `manage.AddExit` 写 `/etc/5gpn/exits/<name>.{type,uri,yaml}`；随后**尽力**注册 sing-box 桥 | 基本一致，**差异 D09** |
| 11 | `--rename-exit <old> <new>` | `rename_exit`：改名并同步 current-exit/策略/规则引用 | `manage` 层同名改名 + `cfg.Final` 同步（`internal/manage/manager_exits.go:138-139`） | 一致 |
| 12 | `--set-exit <name\|local\|smart>` | `set_exit` → `apply_current_exit`（`/usr/local/bin/5gpn-apply-exit.sh`，nft mark + 启停 mihomo 实例） | `manager.SetExit` → `ExitStore.ApplyCurrentExit`（`internal/manage/exits.go:1169`）：local/smart/命名三分支齐全；smart 要求 rules.conf 已存在（与旧一致）；切换走 sing-box bridge engine | 一致；命名出口下规则是否仍参与决策见 **D10** |
| 13 | `--del-exit <name>` | `del_exit` | `manage.DeleteEgress`：删文件 + `cfg.Final` 回落 DIRECT（`internal/manage/manager.go:106`） | 一致 |
| 14 | `--set-rules [file]` | `set_rules`（文件/stdin/粘贴） | `cmd/5gpn-ctl/rules.go` + `rules.Store.SetRules`：备份 + flock + 编译校验（`Store.Compile`，见 D21） | 一致 |
| 15 | `--show-rules` | `show_rules`：`cat rules.conf`，缺文件时提示 `--set-rules` | 同样 cat 文件 | 一致 |
| 16 | `--add-rule <rule>` | `add_rule`：顶端插入一条规则并重建 | `Store.AddRule`：同上（锁 + 备份 + 编译校验） | 一致 |
| 17 | `--add-ruleset <url\|path> <exit\|category\|direct\|block>` | `add_ruleset`（`lib/rules.sh:185-194`）：URL/绝对路径校验后转为 `RULE-SET,<source>,<policy>` 再 `add_rule` | `Store.AddRuleSet`（`internal/rules/store.go:450`）：同一校验文案（"rule-set file not found" / "must be an http(s) URL or absolute local path"） | 行为一致；**差异 D08**（usage 文案仍称 mihomo） |
| 18 | `--import-rules <file>` | `import_rules`（`lib/rules.sh:196`）：`rules-import.py` 转换 + `PGW_KEEP_CATEGORIES`/`PGW_DIRECT_CATEGORIES`（环境变量优先，缺省读持久化文件并回写） | `ruleset.Convert` + `ConvertOptionsFromEnv`（`internal/ruleset/import.go:58`）：同一折叠规则与 `converted=/dropped=/CATEGORIES=` 报告格式 | 转换一致；**差异 D28**（KEEP/DIRECT 不再持久化到文件） |
| 19 | `--set-policy <cat> <target>` | `set_policy` | `policy.Map.Set` + `Store` 重建 | 一致 |
| 20 | `--del-policy <cat>` | `del_policy` | `policy.Map.Delete` | 一致 |
| 21 | `--rename-policy <old> <new>` | `rename_policy`（同步更新规则与映射） | `policy.Map.Rename`（改规则行末尾分类 + 映射） | 一致 |
| 22 | `--proxy-domain <domain> <target>` | `proxy_domain`（`lib/rules.sh:351-404`）：双引擎事务（rules.conf 前插 `DOMAIN-SUFFIX` + `domain-overrides.conf` + `gfwlist-extra-local.txt`），随后 `regen_smart` 与 `$updater --offline`，失败回滚三文件 | `Store.ProxyDomain`（`internal/rules/store.go:545`）：同一三文件、同一回滚、同一成功文案；改用 `renderOverrideSets` 直接渲染 override-*.txt 并经 Go DNS pipeline 校验可见性 | 基本一致，**差异 D16**（不跑 updater --offline；生产未接线 `DNSUpdater`/`Apply`） |
| 23 | `--show-policy` | `show_policy`：`category=target` 行 | `policy.Map.Show`：排序后同一格式 | 一致 |
| 24 | `--setup-tgbot` | `setup_tgbot`：交互/环境变量收 token 与 admin IDs，写 `tgbot.env`（0600），装 `5gpn-tgbot.service` | `cmd/5gpn-ctl/services.go:defaultSetupTgBot` + `internal/service/tgbot.go`：同一流程；另把 token/admins 写入 `5gpn-go.json`（见 D14） | 一致（除 D14） |
| 25 | `--setup-whatsapp` | `install_whatsapp_shim` + `systemctl restart sniproxy wa-shim` | `cmdSetupWhatsApp`：只写 `whatsapp.net/whatsapp.com` 进 `gfwlist-extra-local.txt` 并重启 Go runtime；**不装 wa-shim 单元** | **差异 D06**（行为按 §11 有意变更；usage 文案未同步） |
| 26 | `--uninstall` | `do_uninstall`（`lib/uninstall.sh`）：停/禁全部服务，删 `/opt/5gpn`、`/etc/mosdns`、`/etc/sniproxy.conf`、全部出口、防火墙清理；**保留 LE 证书与 swapfile** | `internal/install/uninstall.go:Uninstall`：同一删除清单与同一保留（证书 + swapfile，含同一提示文案） | 一致 |
| + | `-ios` | `regenerate_ios_profile`（`install.sh:770`） | `cmdIOS` → `defaultRegenerateIOS`：读 `.domain`/`.public_ip`、写 mobileconfig + index.html + `ios-profile-url.txt` + QR、装 socket 单元 | 一致（细节见 §2） |
| + | `-h/--help/help` | `usage` | 同一 usage 文本（除 --add-exit/--add-ruleset 两处措辞，见 D08 与 §1.2） | 一致 |

### 1.2 安装器与 usage 文本

- 五阶段与旧 `main_install` 一一对应：`install_stage_environment/dependencies/certificate/deploy/finalize` → `internal/install/installer.go:StageEnvironment/StageDependencies/StageCertificate/StageDeploy/StageFinalize`（`:319-370`）；失败不回滚已完成阶段，与旧一致（`stageFailed` 同一警告文案）。
- 升级前置检查与旧一致：`.domain` + mosdns 状态 + quic-proxy 二进制（`internal/install/bootstrap.go:76-93 CheckRuntimeComplete`；mosdns 配置缺失时以 `.remote_dns` 非空为等价条件——合理放宽，因 Go 不再生成 `/etc/mosdns/config.yaml` 作为运行配置，见 §2）。
- usage 文本逐行对照 `install.sh:305-365`：仅两处措辞差异——`--add-exit` 由 "locked mihomo TUN engine" 改为 "locked sing-box SOCKS5 bridge"（有意）；`--add-ruleset` 仍写 "Add a mihomo rule-provider source"（**D08**，应改为 Go 规则集）；环境变量段仍列 `MIHOMO_VERSION`/`MOSDNS_VERSION`（仅作 legacy lock，`internal/install/env.go:11-22` 已注明不再安装二者——文案保留无实际影响，建议同步注明）。

### 1.3 退出码与参数校验（D01–D03）

- 旧：shell 语义，成功 0、失败 1；未知 `$1` 落入 `*) main_install`（**打错一个字母就会触发全新安装**）；多余参数基本静默忽略（`set_custom_dns` 只读 `$1/$2`）。
- Go：`cmd/5gpn-ctl/cli.go` 头部注释明确定义 0 成功 / 2 用法错误 / 1 执行失败；未知选项 → exit 2；定长参数表逐项校验（`need`/`needRange`）；`cli_test.go` 已覆盖 `--bogus`、多余/缺失参数的 exit 2。
- 定性：**三项均为有意变更**（cli.go 注释写明了未知参数改安装为不安全的理由），建议在 M14 文档/CHANGELOG 中写明，不属于回归。

---

## 2. 配置文件对照

| 配置 | 旧生成方式 | Go 生成方式 | 结论 |
|---|---|---|---|
| mosdns 配置 `/etc/mosdns/config.yaml` | `lib/mosdns.yaml.template`（258 行）经 `dns.sh`/`update-rules.sh` 渲染占位符 | `internal/dns/mosdns.yaml.template`（embed）+ `internal/dns/render.go:RenderTemplate/RenderConfigValues`（同一占位符名与上游拆分：remote 首个主用、其余备用；local 4 路双腿） | **逐字节一致**：本次 `diff -q lib/mosdns.yaml.template internal/dns/mosdns.yaml.template` 无输出；`TestEmbeddedTemplateMatchesLib` 钉死该一致性。注意：Go 运行时 DoT 由原生 pipeline 提供，该渲染产物现为兼容/迁移用途，不再是运行配置——属于架构性有意变更 |
| mosdns 状态小文件 | `/etc/mosdns/{.domain,.remote_dns,.local_dns,.public_ip,.cache_size}` 及 `.overseas_dns/.overseas_private_dns/.overseas_public_dns/.sniproxy_dns` | `SetCustomDNS` 与 `internal/install/installer.go:writeDNSState` 写同一组文件、同一内容格式（上游以空格分隔 + `\n`；QUIC 文件 `/var/lib/5gpn-quic/remote-dns` 同） | 一致 |
| override 域名集 | `override-direct/proxy/block.txt` 由 `update-rules.sh` 从 `domain-overrides.conf` 渲染 | `Store.renderOverrideSets`（`internal/rules/store.go`）：按 action 分组、排序后写同一三个文件 | 一致 |
| sniproxy 配置 `/etc/sniproxy.conf` | `lib/sniproxy.conf`（48 行）：`user pxout`、`ipv4_only`、HTTP `0.0.0.0:80`、TLS `127.0.0.1:8443`、fallback `.* *:80` / `.* *:443` | `internal/ingress/sniproxy.go:SniproxyConfig.RenderConfig`：同一 user/resolver/监听/fallback；`TestRenderConfig` 覆盖全部关键行 | **小差异 D11**：Go 渲染丢掉了被注释的 `access_log` 示例块，并保留了已过时的注释 “wa-shim owns public TCP/443…”（wa-shim 已退役）。语义无影响 |
| sing-box 桥配置 `/opt/5gpn/etc/sing-box/<name>.json` | 无旧等价物；旧为每出口 mihomo YAML（`mihomo-exit-config.py`：`mode: rule`、TUN `pgw-<name>`、单 proxy `out` + `rules: [MATCH,out]`、sniffer） | `internal/dataplane/bridge/bridge.go:Config`：`{log:{level:info}, inbounds:[{type:socks, listen:127.0.0.1, listen_port}], outbounds|endpoints:[…], route:{final:<tag>}}`；无 TUN、无 sniff、无 route.rules | **有意替换 D12**（路线 ii）。协议映射逐项对照 spike §2 已实现（`internal/dataplane/outbounds/mapping.go`：Reality 强制 uTLS、Hysteria2 端口范围 `-`→`:`、SS 2022 密钥定长校验、WG 为 endpoint 而非 outbound、socks5h 远端解析无等价物→警告、quic/httpupgrade 传输丢弃→警告、Hysteria2 `obfs=gecko`→报错）。`log.level` 由 mihomo 的 `warning` 改为 `info`（小差异，建议无异议则接受）。`sing-box check` 校验见 `bridge_test.go:TestSingBoxCheck`（无二进制时跳过，**需服务器验收**，见 §8） |
| systemd 单元（新集） | 见 §3 | 见 §3 | 见 §3 |
| iOS 描述文件 `/opt/5gpn/www/ios-dot.mobileconfig` | `generate_ios_profile`（`lib/services.sh:466`）：pretty-print XML；UUID 取 `/proc/sys/kernel/random/uuid` | `internal/profile/ios.go:IOSDoT`：同一全部键值（TLS/ServerName/ServerAddresses/OnDemandRules Cellular→Connect、WiFi→Disconnect、兜底 Disconnect、PayloadIdentifier `com.5gpn.<domain>[.dnssettings]`、PayloadVersion 1）；UUID 取 `uuid.New()` | **语义一致，排版差异 D13**：Go 输出为紧凑单行 XML（旧为缩进多行）。plist 语义等价，iOS 可正常解析；如需逐字节一致可改模板，建议接受现状 |
| iOS 附属文件 | `index.html`（`services.sh:542`）、`ios-profile-url.txt`、`ios-dot.qr.txt`（`qrencode -t ANSIUTF8`） | `cmd/5gpn-ctl/services.go:iosIndexHTML` 与旧 `index.html` **内容逐字一致**；URL 文件同名同格式；QR 改由 `bot.RenderQRCodeANSI` 生成（ANSI 格式保留，不再依赖 qrencode 二进制） | 一致（QR 生成实现变更，视觉等价需服务器抽查，见 §8） |
| iOS HTTP 服务 | `lib/ios-http.py`：路由 `/ios-dot.mobileconfig`（`application/x-apple-aspen-config`）、`/`、`/index.html`，其余 404；socket 激活 | `internal/profile/server.go:Server`：同一路由与 Content-Type；`:8111` 在 socket 单元，`ListenAndServe` 不硬编码端口 | 一致 |
| `tgbot.env` | `setup_tgbot` 写 `TG_BOT_TOKEN/TG_ADMIN_IDS/MGMT`，0600 | `internal/service/tgbot.go:RenderTgBotEnv/WriteTgBotEnv`：同一三个管理键、同一 0600、同一“保留非管理行（含 `TG_STATE_FILE`）”与“管理块前空行” | 一致；**差异 D14**：Go 同时把 token/admins 写进 `5gpn-go.json`（`cmdSetupTgBot` → `Manager.SetBot`），形成双写。手工改一处会漂移，建议文档注明以 `tgbot.env` 为准或以 Go 配置为准 |
| `5gpn-go.json` | 无旧等价物（旧状态散落在 rules.conf/policy-map.conf/exits/*.yaml/tgbot.env/mosdns 状态文件） | `internal/config/config.go`：统一 JSON（egress/final/apps/rules/rulesets/bot/dns/quic/whatsapp），0600 原子写 | **新增**（有意）。但 exits/rules/policy-map 仍以 legacy 文件为权威（`manage.ExitStore` 仍读写 `/etc/5gpn/exits/*.type/.uri` 与 `rules.conf`），Go 配置做镜像——双写关系见 D14 |
| 证书与续期钩子 | `lib/cert.sh` + `lib/renew-hook.sh`（复制 LE 证书到 `/etc/mosdns/certs/` 并重启 mosdns） | `internal/cert/{cert,hooks}.go`：同一复制目标与 hook 路径；续期由 certbot timer 触发；**新增**：`ACMEChallenges.Set`（`cert.go:237-341`）把 token 交给网关，`:80` 由网关直接应答 http-01，续期不再需要停服/放行 80 的旧流程 | 一致 + 有意改进（`internal/install/runtime.go` 已把同一 `ACMEChallenges` 实例交给网关与 cert.Manager，符合 §11 待接线要求） |
| 规则默认文件 | `lib/rules-default.conf`：唯一一条 `RULE-SET,https://clashios.app/static/rules/speedtest-domain-set.yaml,Speedtest`，永远最先合并 | `internal/rules/rules.go:DefaultRulesText`：同一行、同一注释语义；`Store.effectiveLines` 最先合并 | 一致（`TestM14DefaultRulesAreFirst` 通过） |
| GFWList/ChinaList | `lib/update-rules.sh`：下载→解析→渲染→分段发布+回滚；`--offline`/`--render-only` | `cmd/5gpn-ctl/updater.go`：同一上游解析（GFWList base64 解码、ChinaList 明文）与 extras 合并（`gfwlist-extra-local.txt`） | 内容一致；模式缺口见 D07；分段发布/回滚语义在 Go updater 内未见与旧脚本逐段对应的实现，**需服务器验收**（见 §8） |

---

## 3. 服务与端口对照

### 3.1 服务映射表（旧 12 → 新）

旧基准：`REWRITE_INVENTORY.md` §4.3（11 个单元 + `5gpn-go.service`）；Go：`internal/service/services.go:Services()/Replacements()/RemovedUnits()`、`internal/install/units.go`、`internal/service/units.go`。

| 旧单元 | 新对应 | 结论 |
|---|---|---|
| `mosdns.service`（DoT :853，v5.3.4） | `5gpn-go.service` 内原生 Go DNS（`internal/dns`） | 有意替换；DoT :853、证书路径 `/etc/mosdns/certs/`、分流语义保留（§4） |
| `sniproxy.service`（TCP :80 / 回环 :8443） | `5gpn-go.service` 内 Gateway（`internal/ingress`） | 有意替换；端口与 fallback 语义保留（§3.2） |
| `wa-shim.service`（TCP :443） | `5gpn-go.service` 内 Gateway hint 兜底（`REWRITE_PLAN.md` §11）；**无独立单元** | 有意退役；`internal/service/services.go:Replacements` 中该条注释仍写 “native Go WhatsApp shim”，与 §11 口径不一致——文案问题，建议修正注释（与 D06 同类） |
| `quic-proxy.service`（UDP :443） | `5gpn-go.service` 内 `internal/quic.Server`；`cmd/quic-proxy` 二进制保留作诊断工具 | 有意退役；升级时 disable + stop 旧单元（`internal/install` 已实现）。但 **`--status` 仍列出它（D04）**，且 `internal/service/units.go:QUICProxyUnit` 仍保留完整单元文本（golden 测试钉死）——文本保留本身是合理的（供升级检测/回滚），问题只在状态输出 |
| `5gpn-tgbot.service` | `5gpn-tgbot.service`（同名）：ExecStart 由 `python3 tgbot.py` 改为 `5gpn-go run-bot`；`EnvironmentFile=tgbot.env`、重启策略不变 | 一致（除执行体） |
| `5gpn-mihomo@.service`（每出口 + smart） | `5gpn-singbox@.service`（`internal/install/units.go:SingBoxUnit`）：`sing-box run -c <ConfigDir>/%i.json`，`Type=simple`、`Restart=on-failure`、`RestartSec=5`、`LimitNOFILE=65535`、`GOGC=50`/`GOMEMLIMIT=128MiB` 均保留；`User` 由 root 改为 `pxout`（桥只需回环 SOCKS 端口，无需特权，有意）；新增 `ProtectSystem=full` + `ReadWritePaths` | 有意替换；实例命名规则一致（`SingBoxUnitName`，`5gpn-singbox@<name>.service`） |
| `5gpn-exit.service` | 无；切换走 bridge engine + `current-exit` 文件 | **有意退役 D17**；`RemovedUnits()` 已列入 |
| `5gpn-ios-profile.socket` + `5gpn-ios-profile@.service` | 同名同形：socket `ListenStream=0.0.0.0:8111`、`Accept=yes`；service `ExecStart=5gpn-go run-ios-profile`、`StandardInput=socket`、`Environment=WWW_DIR=/opt/5gpn/www` | 一致（除执行体） |
| `update-mosdns-rules.timer` | 同名：`OnCalendar Sun 03:00`、`Persistent=true` 不变；执行体由 shell 脚本改为 Go updater（同一路径 `/usr/local/bin/update-mosdns-rules.sh` 的说法见 `Replacements`；实际该路径的 Go 实现归属待 M14 后确认，见 §8） | 一致 |
| `certbot.timer` | 同名，certbot 自有 timer，仅 enable | 一致 |
| `5gpn-go.service`（新） | 主网关单元（`internal/install/units.go:GatewayUnit`）：`ExecStart=<bin> run`，`Environment=PGW_GO_CONFIG/PGW_GO_OFFSET`，`Restart=on-failure/RestartSec=3`，新增 `NoNewPrivileges` + `ProtectSystem=full` + `ReadWritePaths=/opt/5gpn /etc/5gpn /etc/mosdns /var/lib/5gpn /var/log/5gpn` | 新增（有意；加固为新增项，不改变对外行为） |

### 3.2 端口与监听

| 端口 | 旧 | Go | 结论 |
|---|---|---|---|
| 80/TCP | sniproxy HTTP 监听 `0.0.0.0:80`；ACME 时 certbot standalone 临时占用 | Gateway `HTTPListen` 默认 `0.0.0.0:80`（`internal/ingress/gateway.go:155`）；ACME http-01 由网关直接应答（`gateway.go:395`） | 一致 + 改进（续期不停服） |
| 443/TCP | wa-shim `0.0.0.0:443`（Noise 分类，fail-open 到 `127.0.0.1:8443`） | Gateway `TLSListen` 默认 `0.0.0.0:443` 独占；SNI/Host peek + hint 兜底还原目标后重新拨号 | 有意替换（路线 ii）；WhatsApp Noise 经 hint 拨 `g.whatsapp.net:443`（`internal/ingress/gateway_test.go` 有覆盖） |
| 443/UDP | quic-proxy 独立进程 | 网关进程内 `internal/quic.Server`；`cmd/quic-proxy` 仅作诊断 | 有意替换；默认值变化见 **D20** |
| 853/TCP | mosdns DoT | Go DoT `DefaultDoTListen = "0.0.0.0:853"`（`internal/dns/config.go:23`），TLS ≥1.2，证书 `/etc/mosdns/certs/` | 一致 |
| 8111/TCP | ios-http.py 经 socket 激活 | `internal/profile.Server` 经同一 socket 激活；`ListenAndServe` 不硬编码端口 | 一致 |
| 8443/TCP（回环） | sniproxy TLS 后端 | **无监听** | **有意移除 D18**（fail-open 目标随 sniproxy 消失）；旧 wa-shim 指向它的配置不再存在 |
| 客户端网段 | `172.22.0.0/16`（透明代理客户端） | 同一 CIDR：DNS `DefaultPrivateCIDR`（`internal/dns/config.go:32`）、QUIC `DefaultClientCIDR`（`internal/quic/config.go:20`）、Gateway 默认 `ClientCIDRs`（`internal/install/runtime.go:150-154`） | 一致；另见 **D19** |

---

## 4. 规则与分流对照

### 4.1 判定链（静态对照）

- 规则解析：`internal/rules/rules.go:Parse/ParseTable` 覆盖 `DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/IP-CIDR6（归一为 IP-CIDR）/RULE-SET/RULESET/GEOSITE/GEOIP/FINAL`，与 `mihomo-router-config.py` 的类型表一致；`FINAL` 必须最后一行、之后有规则即报错（`rules.go:186` 起），与旧一致（`TestM14FinalMustBeLast` 通过）。
- 目标解析：`internal/policy/policy.go:220 ResolveTarget` 与旧 `target()`（`lib/mihomo-router-config.py:189-207`）**逐支一致**，包括 policy-map 解析后只认 `direct/dir` 与 `block/reject`（`local/direct-out/reject-drop` 在第二段不折叠，两边同错同对——`TestM14ResolveTargetMatchesRouterConfig` 已钉死）。
- 分类折叠：`internal/ruleset/import.go:Convert` 保留 `DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/IP-CIDR6/RULE-SET/GEOIP/GEOSITE`，丢弃 `PROCESS-NAME/SRC-IP/SRC-PORT/DEST-PORT/IN-PORT/MAC-ADDRESS/DEVICE-NAME/IP-ASN/USER-AGENT/SUBNET/PROTOCOL/CELLULAR-RADIO/SSID`，`OR/AND` 扁平化，修饰符剥离，`FINAL` 留末尾；默认折叠 `dir/direct/china/lan/domestic→direct`、含 `advert/hijack/privacy/reject/广告/malware→block`、其余→`Proxy`——与 `lib/rules-import.py` 一致（既有 `import_test.go` 覆盖）。
- 规则集加载：`.mrs` 解码器保留（`internal/ruleset/mrs.go` + `zstd.go`，`testdata/telegram.mrs` golden）；本地 classical 文本、远程 text/yaml、内容寻址缓存（`ruleset.Load/CacheContent`）与旧一致；`.mrs`→`.srs` 转换已按路线 ii 废弃（sing-box 侧不再需要规则集，`REWRITE_PLAN.md` §11）——有意。
- DNS 管线：`internal/dns/pipeline.go:Decide` 按模板顺序实现：AAAA(28)/SVCB(64)/HTTPS(65) 一律拒绝；私网客户端（`172.22.0.0/16`）override-block→拒绝、override-direct→本地、override-proxy + A→合成网关 IP、APNs `push.apple.com` 与 Gmail（`imap/smtp/pop.gmail.com`）永不合成、ChinaList→本地、GFWList + A→合成、其余 A→合成、其余→海外；公网客户端 ChinaList→本地、其余→海外。上游阈值与模板一致：远程 fallback 1000ms、本地 TCP 兜底 150ms、海外兜底 800ms（`internal/dns/config.go:39-41`）、lazy 缓存 TTL 300s（`internal/dns/cache.go:12`）、ECS `139.226.48.1`、兜底含 `22.22.22.22`（`internal/dns/upstream.go`）。模板本身逐字节一致（§2）。

### 4.2 应用分流

- 应用目录 12 个与 `tgbot.py:APP_CATALOG` **逐项一致**：key、emoji、中文名、Telegram 自定义 emoji 图标 id、`RuleLines`（含 `chatgpt` 用 `DOMAIN-SUFFIX,openai.com/chatgpt.com` 而不用 GEOSITE、`meta` 用 `GEOSITE,facebook/instagram/whatsapp` 三条）全部相同（`internal/apps/apps.go:30-41`）。旧清单称 Go“多 grok、少 4 个”的记载已过期，以代码为准；`apps.go:5` 注释说明无 grok 条目（Grok 走 X 的 `GEOSITE,twitter`），与 Python 一致。
- 但应用规则的**生效路径**变了（见 D24）：旧 `op_set_app` 把应用规则写进 `rules.conf`（`_app_rules_text` → `op_set_rules`），按文件顺序参与首个匹配；Go 把应用选择存进 Go 配置（`Manager.SetApp`），由 `policy.Engine.Match` 在“规则表之后、FINAL 之前”统一应用。`apps.Rules()` 展开的是 `Core` 域名后缀（`DOMAIN-SUFFIX`），而非 `RuleLines` 里的 GEOSITE——GEOSITE 部分在实时路径上不生效（与 D21 同源）。

### 4.3 严重遗漏 D21：规则集规则在实时网关不接线

证据链（全部为代码引用，可复核）：

1. 实时决策唯一入口是 `manage.Manager.Decision`（`internal/manage/manager.go:71-75`）：`policy.New(m.cfg).Match(appKey, domain)`。
2. `policy.New`（`internal/policy/policy.go:265`）用 `rules.Parse(cfg.Rules, …)` 解析规则，**不传 resolver**；`Rule.Matches`（`internal/rules/rules.go:75`）对 `RULE-SET/GEOSITE/GEOIP` 在 `Set == nil` 时直接返回 `false`。
3. 能挂上已加载规则集的唯一构造 `policy.NewChain`（`policy.go:287`）在全仓生产代码中**零调用**（`grep NewChain` 仅命中定义、注释与测试）。
4. 已解析的表只存在于 `rules.Store.Compile()`（`internal/rules/store.go:211`，经 `s.resolveSet` 加载规则集），但 `Store.Apply` 与 `Store.DNSUpdater` 在生产接线（`cmd/5gpn-ctl/deps.go`、`cmd/5gpn-go/main.go`、`internal/install/runtime.go`）中**均未被赋值**（全仓 `grep` 无赋值点）；`Regen()` 因此只做编译校验，编出的 `Model` 被丢弃；`--set-exit smart` 的 `SetSmartRebuilder` 调 `store.Regen()` 同样丢弃结果。
5. 后果：`rules.conf` 里任何 `RULE-SET/GEOSITE/GEOIP` 行（含内置默认的 Speedtest 规则、全部 12 个应用的 GEOSITE 规则）在实时网关**静默永不匹配**，流量落到应用 Core 后缀覆盖或 FINAL。旧实现里这些规则由 mihomo 在 `regen_smart` 时编译进 router 配置并真实生效。
6. 本次审计测试 `TestM14InventoryRuleDecisions` 之所以通过，是因为它显式用 `NewChain` + 人工 `resolve` 注入规则集——恰好反证了：判定逻辑本身正确，缺的是生产接线。

建议处理：**补实现**——把 `Store.Compile()` 的已解析表（或其 Model）作为单一事实源交给 `Manager.Decision`/Gateway（例如 Manager 持有最新 `*rules.Table`，`SetRules/AddRule/Regen` 成功后原子替换；`NewRuntime` 的 decider 改用 `NewChain`），并补一个“GEOSITE 规则在 Manager.Decision 层命中”的回归测试。未修之前不要宣称分流与旧版一致。

### 4.4 其他规则差异

- **D22**：`Engine.MatchIP`（`policy.go:345`）没有应用覆盖分支，`Match` 有——同一引擎内不一致。旧实现无此区分（IP 规则与域名规则同在 mihomo 规则表里）。建议补实现（MatchIP 同样查 app 覆盖，或明确文档说明 IP 字面量不走应用覆盖）。
- **D23**：规则命中但分类无法解析时，旧 `target()` 在 `regen_smart` 生成配置时 `die()`（大声失败、不服务新配置）；Go `decideRule` 返回 `Decision{Action: "", Err: …}`（`policy.go:370-375`），网关 `pickDialer` 把 `""` 当 DIRECT（`internal/ingress/gateway.go:360-365`，注释称“未知出口回落 Direct”）——**fail-open 走直连**。`TestM14UnresolvableCategory` 已钉死该行为。建议：至少在网关日志/指标里记录该类回落（现无证据表明有计数），或改为按旧行为在规则写入时拒绝（`Store.Compile` 已做目标校验，写入侧已拦；运行时仍可能因出口被删而撞上——`DeleteEgress` 已拦 `cfg.Final`，但 policy-map 引用的出口被删时仍可撞上）。
- **D24**：应用覆盖顺序变化（见 §4.2）。另：旧 `op_set_app` 在当前出口不是 `local`/`smart` 时先执行 `--set-exit smart`（`lib/tgbot.py:1544` 起）；Go `Manager.SetApp` 只写配置，不切 smart（见 D10）。两者叠加：旧版“设应用即启用智能分流”，Go 版“设应用不改变当前出口模式”——若当前是命名出口，应用覆盖是否生效取决于 D10 的答案。

### 4.5 DNS 侧补充

- `SetCustomDNS` 仍写 `wa-shim.env`（`internal/dns/manage.go` 内 `updateWAShimResolver`）——shim 已退役，该文件不再被任何组件读取（**D15**，无害遗留写入，建议删除或注明）。
- DoH 阻断（`dns.google`）与 Google 下载链路修复规则是 5gpn-next 的机制，旧 5GPN-X 没有，Go 也没有——**双方一致缺失，不计差异**。

### 4.6 本次新增审计测试

文件：`internal/policy/m14_behavior_audit_test.go`（6 个测试，全部通过，`go test ./internal/policy/ -run TestM14 -v`）：

| 测试 | 验证的旧语义 | 结果 |
|---|---|---|
| `TestM14InventoryRuleDecisions` | 清单样例：DOMAIN-SUFFIX/精确 DOMAIN/关键词/GEOSITE/Speedtest 默认规则/IP-CIDR/FINAL | 通过（含 Speedtest 规则集命中，需 policy-map 有 `Speedtest` 映射——与 store 播种行为一致） |
| `TestM14DefaultRulesAreFirst` | `rules-default.conf` 唯一 Speedtest 行最先 | 通过 |
| `TestM14ResolveTargetMatchesRouterConfig` | `target()` 两段折叠（含第二段不认 `local` 的原样行为）与未知出口报错 | 通过 |
| `TestM14FinalMustBeLast` | FINAL 后有规则 / 双 FINAL 均报错 | 通过 |
| `TestM14UnresolvableCategory` | 未解析分类 → `Action=""` + `Err`（D23 的证据） | 通过 |
| `TestM14AppOverrideAfterRules` | 无规则命中时应用覆盖生效；有规则命中时规则胜过应用覆盖 | 通过 |

---

## 5. Telegram Bot 对照

旧基准：`lib/tgbot.py`（2765 行）；Go：`internal/bot/{handler,model,live,ops,telegram,state,metrics,qrcode}.go`。

### 5.1 一致项（已验证）

- 文本命令：`/id`（仅返回调用者数字 id，不鉴权，文案 `你的 Telegram 数字 ID: <code>%d</code>`）、`/start`、`/menu`、`/status`、`/exits`、`/rules`、`/cancel`、未知命令 `未知命令。发送 /menu 打开操作面板。`——与 `tgbot.py:2105-2134` 逐字一致（`internal/bot/handler.go:502-545`）。
- 主菜单：文案 `5GPN-X\n选择一个操作：`、5 个按钮与回调（`📊 状态→act:status`、`🌐 出口管理→menu:exits`、`📑 分流管理→menu:rules`、`🛠️ 5GPN 管理→menu:dot`、`📱 iOS 二维码→act:ios`）逐字一致；`BOT_COMMANDS`（menu/status/exits/rules/id）逐字一致。
- 子菜单：规则菜单、分流菜单、DoT 菜单（更改域名/国际 DNS/国内 DNS/续期证书/重启服务/日志）、出口菜单、应用菜单、策略菜单、规则类型菜单（6 类 + 中文标签）、删除规则/规则集菜单——本次抽查的 30 余条按钮文案与回调 data 在 Go 非测试代码中全部存在；回调前缀 `menu:/act:/exit:/exit_set:/exit_test:/exit_rename:/exit_delete:/exitdel:/exitren:/exit_add/exits:check/rules:/raddt:/raddo:/rsadd:/ruledel:/rulesetdel:/pol:/ps:/app:/appset:/dot:/logs:/ios_back:/cancel:` 在两边均有出现（计数法粗查：`menu:` 59/59、`act:` 13/13、`dot:` 8/8、`cancel:` 4/4；其余前缀计数相近，差异来自 Go 侧的测试与分发样板，非语义差异）。
- `op_status` 状态卡：标题、✅/❌ 服务行、出口行、域名行、内存档行（`<=50000` 为低内存）、异常汇总行、系统指标行——`internal/bot/live.go:271-310` 与 `tgbot.py:op_status`（`:873`）逐行一致。
- 操作层：`internal/bot/ops.go` 与 `live.go` 已实现旧 `op_*` 的对应操作（出口增删改查/批量添加/订阅解析/`mask_uri_secret`、规则增删改/规则集/策略映射/应用分流、DoT 域名与 DNS 上游、证书续期、服务重启、日志 tail、iOS 发送、更新规则、健康检查）；`internal/bot/live_test.go` 与 `handler_flow_test.go` 覆盖主流程。

### 5.2 差异项

- **D25**：回调过期时 Go 回复 `消息已失效`（`internal/bot/handler.go:666`）；旧 `tgbot.py` 里没有该字符串，过期/重复回调走静默 `answer_callback_async`（如 `handle_callback` 的 ios_back 去重分支）。新文案为 Go 新增，用户可见措辞变化——小差异，建议接受或改回静默。
- **D26（M14 待定项，已知）**：`internal/bot/model.go:25-38` 的 `Services`（mosdns/sniproxy/wa-shim/quic-proxy/5gpn-ios-profile/5gpn-tgbot）、`RestartServices`（同上 + `5gpn-ios-profile.socket`）、`StatusItems`（mosdns/sniproxy/quic-proxy/ios socket/tgbot）仍是 `tgbot.py` 原样，其中 mosdns、sniproxy、wa-shim、quic-proxy 四者已退役，现都在 `5gpn-go.service` 内。按任务要求列为 M14 待定，不擅自改；`REWRITE_PLAN.md` §11 已要求重设计为新架构（5gpn-go + `5gpn-singbox@<出口>` 动态实例 + ios-profile + tgbot），改动时同步更新 `model_test.go` golden 测试。注意：`op_status` 与日志/重启操作实际查询的也是这些旧单元名，因此 Bot 状态页与重启功能在新架构上目前会显示旧服务为 down/重启失败——**需服务器验收确认实际表现**（见 §8）。
- **D27**：`op_status` 指标异常时，旧版追加 `（服务器指标获取失败：…）`；Go `live.go` 无条件追加 `SystemMetrics()` 返回值（其内部失败时返回何值未在本次审计中确认）。小差异，需核对 `SystemMetrics` 的失败分支。

---

## 6. 旧实现有、Go 实现缺的 / Go 实现有、旧实现无的

### 6.1 旧有、Go 缺（按 §7 编号）

| 项 | 证据 | 建议 |
|---|---|---|
| 规则集规则的实时生效（D21） | §4.3 证据链 | **补实现**（最高优先级） |
| `--update-rules --offline/--render-only`（D07） | `lib/update-rules.sh:304` 有三种模式；Go CLI 只有在线模式 | 补实现（CLI 透传两个 flag；离线模式对无网/弱网服务器有实际意义） |
| `proxy-domain` 的 updater `--offline` 收尾与 `Store.Apply` 接线（D16） | `lib/rules.sh:400-401`；生产无 `DNSUpdater`/`Apply` 赋值 | 补实现或文档说明：确认 `renderOverrideSets` + `Regen` 校验已等价覆盖，否则接线 |
| `import-rules` 的 KEEP/DIRECT 持久化文件（D28） | `lib/rules.sh:204-212` 写回文件并下次回读；Go 只读 env | 补实现（恢复文件回读/回写）或文档说明改为仅环境变量 |
| `MatchIP` 的应用覆盖（D22） | `policy.go:345` 无 app 分支 | 补实现 |
| `--status` 的旧服务行（mosdns/sniproxy/wa-shim）（D04 的反面） | `services.sh:815` | 有意退役，不补；但应修掉残留的 `quic-proxy.service` 行 |
| wa-shim 垫片本体（D06） | `lib/wa-shim.py` | 有意退役（§11），不补 |
| mihomo TUN 数据面与 mihomo 配置生成 | `lib/mihomo-*.py` | 有意删除（路线 ii），不补 |
| mosdns/sniproxy 二进制 | `lib/services.sh` | 有意删除，不补 |

### 6.2 Go 有、旧无（新增行为）

| 项 | 证据 | 定性 |
|---|---|---|
| 退出码 2（用法错误） | `cmd/5gpn-ctl/cli.go` | 有意改进，建议文档注明 |
| 未知参数拒绝安装 | 同上 | 有意改进（防误操作） |
| `--status` 的 Version 行与 Port 探测行 | `internal/service/status.go`、`manager.go:CollectStatus` | 新增信息；Port 行 TCP 443 标签过时见 D05 |
| `5gpn-go.json` 统一配置 | `internal/config/config.go` | 有意新增；双写关系见 D14 |
| 网关应用层 ClientCIDR 校验 | `internal/ingress/gateway.go:324` + `internal/install/runtime.go:150` | 有意新增防御（防火墙之外的第二层） |
| ACME http-01 由网关 :80 直接应答 | `internal/ingress/gateway.go:395` + `internal/cert/cert.go:237` | 有意改进（续期不停服） |
| QUIC `max-sessions` 上限与 `client-cidr`/`gateway-ip`/`socks5` flags | `internal/quic/config.go`、`cmd/quic-proxy/main.go:41-48` | 新增能力；默认值变化见 D20 |
| 自连接防护/首字节看门狗/坏目标缓存等 egress 加固 | `internal/egress/{guard,dial}.go` | 有意新增（NEXT_ALIGNMENT §2.4 借鉴） |
| `sing-box check` 静态校验桥配置 | `internal/dataplane/bridge/*_test.go` | 新增验证手段 |
| Bot 回调过期文案 `消息已失效` | D25 | 新增措辞，建议接受或改回静默 |

### 6.3 双方一致缺失（不计差异）

- Web 面板与广告拦截：按 README 与 `REWRITE_PLAN.md` §1.5 明确不在范围，双方均无。
- DoH 阻断与 Google 下载链路修复：5gpn-next 有，旧 5GPN-X 与 Go 重写均无。

---

## 7. 差异登记（共 29 项）

| 编号 | 差异 | 位置 | 性质 | 建议处理 |
|---|---|---|---|---|
| D01 | 未知参数触发全新安装 → exit 2 拒绝 | `install.sh:772-774` vs `cmd/5gpn-ctl/cli.go:Run default` | 有意 | 文档说明 |
| D02 | 退出码新增 2（用法错误） | `cli.go` 头部注释 | 有意 | 文档说明 |
| D03 | `--set-dns` 多余参数：静默忽略 → usage 错误 | `lib/dns.sh:194` vs `cli.go:needRange(1,2)` | 有意收紧 | 文档说明 |
| D04 | `--status` 仍列已退役的 `quic-proxy.service` | `internal/service/manager.go:240 CollectStatus`（与 `Services()` 已去掉它矛盾） | **遗漏** | 补实现：从 CollectStatus 移除（或改为仅当旧单元存在时显示） |
| D05 | `--status` 新增 Version/Port 行；TCP 443 端口标签仍称 "WhatsApp shim" | `internal/service/manager.go:240-270`、`status.go` | 新增 + 措辞遗留 | 补实现：修正标签为 Gateway/QUIC（TCP 443 应为网关 TLS） |
| D06 | `--setup-whatsapp` 不再安装 shim；但 usage 仍称“安装/修复 WhatsApp 垫片” | `cmd/5gpn-ctl/services.go:cmdSetupWhatsApp`、`cli.go:usageText` | 行为有意，文案遗留 | 文档说明：同步 usage 文案为“确保网关接管 :443 并登记 WhatsApp 域名” |
| D07 | `--update-rules` 无 `--offline`/`--render-only` | `lib/update-rules.sh:304` vs `cmd/5gpn-ctl/updater.go` | **缺口** | 补实现 |
| D08 | `--add-ruleset` usage 仍称 "mihomo rule-provider" | `cli.go:usageText` | 措辞遗留 | 文档说明：改为 Go 规则集 |
| D09 | `--add-exit` 桥注册失败仅警告、出口保留 | `cmd/5gpn-ctl/exits.go:cmdAddExit` | 新行为待确认 | 请总协调确认：是否应回滚出口（旧 add_exit 无此步骤，属新增语义） |
| D10 | `SetApp` 不强制切 smart；命名出口下规则/应用覆盖是否生效未证实 | `lib/tgbot.py:op_set_app` vs `internal/manage/manager.go:178 SetApp`；`policy.Engine.Match` 不读 current-exit | **待定** | 需服务器验收（§8）；若确认不一致则补实现（SetApp 切 smart，或 Decision 按 current-exit 短路） |
| D11 | sniproxy 渲染丢注释 access_log 块，保留过时 wa-shim 注释 | `internal/ingress/sniproxy.go:RenderConfig` vs `lib/sniproxy.conf` | 小差异 | 文档说明：修正注释即可 |
| D12 | 桥配置取代 mihomo 配置；`log.level` warning→info；WG 为 endpoint | `internal/dataplane/bridge/bridge.go` | 有意 | 文档说明 |
| D13 | iOS mobileconfig 由缩进 XML 改为紧凑单行；QR 改 Go 生成 | `internal/profile/ios.go:IOSDoT` | 有意/等价 | 接受；服务器抽查 QR 可扫性（§8） |
| D14 | tgbot token/admins 双写 `tgbot.env` + `5gpn-go.json` | `cmd/5gpn-ctl/services.go:defaultSetupTgBot` | 新行为 | 文档说明：注明权威来源 |
| D15 | `--set-dns` 仍写已无人读取的 `wa-shim.env` | `internal/dns/manage.go:SetCustomDNS` | 遗留写入 | 补实现：删除该写操作（或注明保留原因） |
| D16 | `proxy-domain` 不跑 updater `--offline`；`Store.Apply`/`DNSUpdater` 生产未接线，`Regen` 仅编译校验 | `lib/rules.sh:400-401` vs `internal/rules/store.go:241`；全仓无赋值点 | **缺口** | 补实现或文档说明（与 D21 同源：确认无生成物可应用） |
| D17 | `5gpn-exit.service` 退役 | `internal/service/services.go:RemovedUnits` | 有意 | 文档说明 |
| D18 | `:8443` 回环监听消失 | 路线 ii | 有意 | 文档说明 |
| D19 | Gateway 空 `ClientCIDRs` 时放行全部，仅 `install.Runtime` 填默认 | `internal/ingress/gateway.go:324-325` vs `internal/install/runtime.go:150-154` | 接线依赖 | 补实现：Gateway 零值默认 `172.22.0.0/16`（与 DNS/QUIC 的默认值一致），不依赖调用方 |
| D20 | QUIC 默认 idle 300s→90s；新增 max-sessions 512 上限与新 flags | 清单 §2.3（旧 `-idle-timeout` 默认 300s）vs `internal/quic/config.go:16-17` | 有意变更 | 需服务器验收：90s/512 在生产会话量下是否合适 |
| D21 | **规则集规则（GEOSITE/GEOIP/RULE-SET）在实时网关不接线** | §4.3 证据链 | **严重遗漏** | **补实现**（§4.3 末段方案） |
| D22 | `MatchIP` 无应用覆盖 | `internal/policy/policy.go:345` vs `:298` | 内部不一致 | 补实现 |
| D23 | 未解析分类 fail-open 走 DIRECT（旧为生成时 die） | `internal/policy/policy.go:370` + `internal/ingress/gateway.go:360` | 行为变更 | 补实现：网关记录该回落的指标/日志；或写入侧已拦则文档说明 |
| D24 | 应用覆盖顺序：旧按 rules.conf 文件顺序，Go 恒在全部规则后、FINAL 前 | `lib/tgbot.py:op_set_app` vs `internal/policy/policy.go:298` | 顺序差异 | 请总协调裁决：恢复文件顺序语义，或文档说明新顺序 |
| D25 | Bot 回调过期新文案 `消息已失效`（旧无此串、静默处理） | `internal/bot/handler.go:666` | 小差异 | 接受或改回静默 |
| D26 | Bot 服务列表仍为退役服务名 | `internal/bot/model.go:25-38` | M14 待定（已知） | 按 REWRITE_PLAN §11 重设计（不在本次擅自改） |
| D27 | `op_status` 指标异常处理：旧追加失败行，Go 直接追加返回值 | `lib/tgbot.py:op_status` vs `internal/bot/live.go:271` | 小差异 | 核对 `SystemMetrics` 失败分支后定 |
| D28 | `import-rules` 的 KEEP/DIRECT 分类不再持久化到文件 | `lib/rules.sh:204-212` vs `internal/ruleset/import.go:58` | **缺口** | 补实现（恢复文件回读/回写） |
| D29 | 安装器锁定 Go 1.22.4 工具链，但 `go.mod` 要求 `go 1.23`；构建依赖 `GOTOOLCHAIN=auto` 联网下载新工具链 | `internal/install/env.go:28`、`internal/service/binary.go:114` vs `go.mod:go 1.23`；全仓无 `GOTOOLCHAIN` 设置 | 待验证 | 需服务器验收：离线/弱网安装是否会构建失败；否则把锁定版本升到 ≥1.23 |

**统计**：29 项按性质分：有意变更 8 项（D01、D02、D03、D12、D13、D17、D18、D20；D06 的行为部分亦属有意）；文档/措辞/新增信息 5 项（D05、D06 文案部分、D08、D11、D14）；缺口待修 7 项（D04、D07、D15、D16、D19、D22、D28）；严重遗漏 1 项（D21）；行为变更待裁决 2 项（D23、D24）；待确认/待验证 3 项（D09、D10、D29）；小差异 2 项（D25、D27）；已知 M14 待定 1 项（D26）。合计 8+5+7+1+2+3+2+1 = 29。

---

## 8. 需服务器验收的项（本沙箱无法验证）

1. `cmd/quic-proxy TestConfiguredDNS`：沙箱无真实 DNS 解析（本次失败 `lookup routing-test.invalid: i/o timeout`），需在服务器重跑。
2. **D21 的端到端影响**：在服务器上用一条 `GEOSITE,google` / `RULE-SET` 规则验证实时分流是否命中（预期当前不命中），以及修复接线后的回归验证。
3. **D10**：当前出口为命名出口时，规则与应用覆盖是否仍改变出站选择；`SetApp` 后是否需要手动切 smart。
4. **D26**：Bot 状态页/日志页/重启页在新架构上的实际显示（旧单元名是否报 down、重启是否报错）。
5. **D20**：QUIC 90s idle / 512 会话上限在生产会话量下的表现；UDP :443 网关进程内服务与旧独立进程的行为对比。
6. **D29**：在目标服务器上跑完整安装，确认 Go 1.22.4 锁定工具链能否构建 `go 1.23` 模块（联网自动下载工具链是否可用；离线是否失败）。
7. **D04/D05**：`--status` 在服务器上的实际输出（确认 `quic-proxy.service` 行是否出现、端口探测行是否准确）。
8. sing-box 桥端到端：`sing-box check` 对生成的桥配置的校验（`TestSingBoxCheck` 在沙箱无二进制时跳过）、每出口桥进程的启动/拨号/UDP ASSOCIATE、WG endpoint 的 `route.final` 接受性（`bridge.go` 头部注释已注明 `sing-box check` 接受、运行时待验证）。
9. Gateway + DNS + QUIC 完整链路：真实客户端 DoT 查询合成网关 IP → TCP/QUIC 接管 → SNI/hint 还原 → 策略判定 → 经 sing-box 桥出站；WhatsApp Noise 流量经 hint 兜底。
10. GFWList/ChinaList 更新的分段发布与回滚（`--update-rules` 在服务器上的实际行为，含失败回滚）；iOS 二维码在手机上可扫、描述文件可安装；证书续期（网关 :80 应答 http-01，不停服）。
11. 低内存档位（≤1GB）下 sing-box 桥与网关的常驻内存（spike 遗留项）。

---

## 附：一致项清单（抽查通过，无差异）

- 5gpn-ctl 26 选项 + `-ios` + help 全部存在，参数形状与旧一致（§1.1）。
- mosdns 模板逐字节一致；状态小文件组、override 三集、iOS index.html 内容一致。
- 证书 argv、续期钩子、卸载保留项（LE 证书 + swapfile）一致。
- 出口列表/检查输出格式串一致；UP/DOWN 等状态词一致；出口命名保留名 `local`/`smart` 与 1–16 字符规则一致（`internal/egress/name.go`）。
- 规则类型表、FINAL 末尾约束、目标解析两段折叠、分类折叠规则、默认 Speedtest 规则一致。
- DNS 判定顺序与阈值（1000/150/800ms、TTL 300s、ECS、22.22.22.22）一致。
- 应用目录 12 项逐字一致；Bot 主菜单/子菜单文案与回调 data 逐字一致；`/id` 等 6 个文本命令一致。
- 锁定版本：sing-box 1.14.5（SHA256 amd64 `ca57e405…`、arm64 `1bd0560b…`，`internal/dataplane/process/binary.go:34-35`）、mihomo 1.19.28 与 mosdns 5.3.4 仅作 legacy lock（不再安装）、sniproxy commit `f8d9a433`（仅作历史记载，不再编译）。
- 安装环境变量名：`DOMAIN/EMAIL/REMOTE_DNS/LOCAL_DNS/LOWMEM/MIHOMO_VERSION/MOSDNS_VERSION/TG_BOT_TOKEN/TG_ADMIN_IDS/TG_STATE_FILE/FIREWALL_MODE/PGW_TUNING/PGW_KEEP_CATEGORIES/PGW_DIRECT_CATEGORIES/MIHOMO_MTU/MIHOMO_STACK` 在 `internal/install/env.go` 均有对应读取。
- 防火墙三模式 preserve/auto/managed 与 sysctl essential/performance 档位、nft egress 标记在 `internal/host` 均有对应实现（本次为静态对照，未逐行 diff，见 §8 服务器验收）。
