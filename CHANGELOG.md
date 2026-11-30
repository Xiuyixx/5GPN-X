# Changelog

## 1.2.10 — 2026-11-30

- 出口切换：从“本机直出”切回命名出口（如 HKBN-WTT）后流量仍走本机 IP（177），面板却显示已是 WTT、出口 IP 也是 WTT 的——切回时 SIGHUP 重载失败并静默回滚到 DIRECT，而配置文件与 current-exit 早已写成 WTT、Bot 也报了“✅ 已切换”。根因：该出口的 sing-box 桥接配置文件（`/opt/5gpn/etc/sing-box/<出口>.json`）已丢失，但桥实例仍注册在网关里；`Up` 走 `Start` 路径只会去读这个派生出来的配置文件，`stat` 不到就直接失败，重载随之回滚。现 `Up` 在实例已注册但配置文件缺失时丢掉过期注册、重新 `Add`，由出口定义重新生成配置文件再起桥——网关启动与 SIGHUP 重载都走同一条路，更新到 1.2.10 重启后即按 current-exit（WTT）正常起桥，不用再手动切一次。回归测试钉死：桥起好后删掉配置文件再 `Up`，旧代码下报 `config …: no such file or directory`，新代码下重新生成配置并起桥成功。

## 1.2.9 — 2026-11-30

- Bot：自更新后旧消息不删——面板（console）消息 ID 只存在内存里，Bot 一重启新进程就不知道旧面板是哪条，更新完成通知只能另发一条新的，旧的“正在更新…”和上一条更新通知全留在聊天里——现面板 ID 持久化进 `tgbot-state.json`，Handler 启动时恢复、每次换面板时保存；更新完成通知改走 reanchor（发新的、删旧的），新通知就是当前面板。回归测试钉死三处：状态文件里面板 ID 跨重载存活、更新通知删掉旧面板并把新消息记为面板、更新通知仍带主面板按钮且标记被消费。注意：1.2.7 那条已在聊天里的旧通知无法由 Bot 删掉（1.2.7 发它时没记消息 ID），需手动长按删除；从 1.2.8 起通知就是面板，下次更新会自动清掉。

## 1.2.8 — 2026-11-30

- Bot：自更新完成后只发一条纯文本通知、面板不重开，管理员得手动敲 /menu 才能回到操作面板——现更新完成通知直接带上主面板按钮（状态/出口/分流/5GPN 管理/iOS 二维码），更新完面板就在眼前。回归测试用假 Telegram 服务钉死通知带 `reply_markup` 且含主面板按钮、标记被消费、无标记时不发消息。
- 安装器：`ValidateSourceDir` 的祖先目录校验只认当前用户（euid），CI 里以 runner 用户跑测试、在 root 所有的 /tmp 下被拒（CI #759 红，11 个 installer 测试全挂）——现 root（uid 0）或当前用户所有的祖先目录都放行，只拒第三方；回归测试用注入 euid 验证（旧代码下失败、新代码下通过）。生产不受影响（安装器永远以 root 跑）。

## 1.2.7 — 2026-11-30

全面审查后的第二批修复：Bot 的两个 panic、更新器换二进制与回滚的健壮性、重载时第三方规则集拉取、以及一批文档纠错。

- Bot：粘贴 vmess 链接加出口时直接 panic（base64 补 `=` 的算式写错，长度不是 4 的倍数就崩），且 panic 被后台 recover 静默吞掉，控制台永远停在“正在添加…”——现修好算式并加回归测试，panic 会记日志并向控制台报错；带括号的 IPv6 DNS（如 `[::1]`）也会 panic，现修好并加测试；状态文件 `tgbot-state.json` 一旦损坏 Bot 就起不来、一直重启循环——现损坏时备份旧文件、从偏移 0 重新开始，Bot 不再因此罢工。
- 自更新：换二进制改成两阶段（先备份两个、再交换两个），备份失败不再留半换状态；回滚改走临时文件 + 原子 rename，不再截断覆盖在线二进制；已存在的备份内容不同时拒绝覆盖（重试不再把真旧版备份丢掉）；换二进制前写 journal，中途被杀下次 Apply 会按 journal 恢复；`renameFile` 临时文件改随机后缀并清扫残留；同时校验 `5gpn-go` 与 `5gpn-ctl` 两个二进制的版本（为此给 `5gpn-ctl` 补上 `version` / `--version`，原来它没有任何查版本的方式）；目标版本不比当前新时拒绝安装（不再能“降级”）；两个管理员同时点更新会被锁互斥（进程内锁 + 文件锁）；更新后只保留最近 2 个版本的备份；下载与解压加大小上限、拒绝重复 tar 条目。
- 升级：回滚失败不再静默丢弃（错误与快照路径进返回信息）；快照补上定时器、续期配置与低内存 drop-in；失败信息给出精确的手动恢复命令；`quic-proxy` 退役失败时可恢复；重启后校验网关真的健康（active + :853 可拨通），不只看 active；`prepareSource` 正式调用 `ValidateSourceDir`（顺带修了它三个既有 bug：sticky 位检测、变量遮蔽、组写判断）；`go build` 先写临时文件再原子落位，不再直接写在线二进制；干净树 checkout 后校验仍干净，旧源码备份只保留最新一份。
- 重载与分流：每次 SIGHUP 重载都会无超时、无缓存地去拉 RULE-SET（含内置 speedtest 列表），第三方一挂就整个重载失败、新出口桥接起不来——现 10 秒总超时、缓存优先、失败时用缓存，proxy/direct 规则拉取失败跳过并记日志（block 规则仍硬失败，不放行）；一条坏规则不再让整表编译失败；`CIDRSet.Match` 的 64 条回溯在嵌套前缀下会漏判（已在真实 geoip:cn 数据上验证不触发，仍改为正确的最长前缀匹配）；规则集转换缓存不再随每次重载泄漏。
- 出口与管理：删出口时本地切换失败不再继续删文件；删出口失败不再先丢规则；重载失败恢复旧配置与旧规则表；出口切换的回滚错误不再吞掉；Bot 里“重启服务”“更新规则”失败不再报成功；切换出口前重新校验出口仍存在且桥仍活着；`5gpn-ctl --help` 补全（之前在半句话处截断）并补上环境变量说明。
- 数据面与 DNS：TCP 中继加 90 秒空闲超时（与 QUIC 一致）；sing-box 崩溃计数 10 分钟健康后清零，不再“累计 6 次就永久放弃”；被接管的桥换端口后网关重新注册拨号器；`Add` 并发不再起两个 sing-box；`:5353` 诊断监听挂了不再拖垮 DoT；DNS 限流桶到上限后硬拒绝；旧版迁移不再丢国内 DNS 上游；代码里残留的真实服务器 IP 全部清除（迁移改按“任意公网 IP”识别，不再比对写死的地址）。
- 清理：删掉无调用者的死代码与整个未使用的 `internal/runtime` 包。文档：手动安装与“检出再升级”的 `PGW_COMMIT` 改成 `sudo env` 形式（写在 sudo 前会被 env_reset 清掉，钉住提交实际不生效）；Gmail/Googlemail 的 IMAP、SMTP、POP 是走网关代理而非返回真实地址；`--proxy-domain` 盖不过 `push.apple.com` 与 `dns.google` 等内置例外；判定顺序补上排在自定义规则之前的内置前置与 DoH 拦截；RULE-SET 仍接受 `.mrs`（只废弃了 GEOSITE 的 `.mrs`）；“最低内存 512 MB”改为建议值。

修 Bot 自更新在服务器上必失败的 bug：更新器把新二进制从 /tmp（tmpfs）`rename` 到 /opt/5gpn/bin（根文件系统），跨文件系统 rename 报 `invalid cross-device link`，更新直接失败（1.2.5 发布后用户在 Bot 里点“检查更新”即复现）。

- 自更新：换二进制改走 `renameFile`——先试 `os.Rename`，跨设备（EXDEV）时复制到目标目录里的临时文件再原地 rename（目标文件系统内仍是原子替换），最后删掉源文件；非 EXDEV 错误原样返回。回归测试钉死两处：`renameFile` 的 EXDEV 兜底与非 EXDEV 透传；一次真实跨文件系统更新（BinDir 在 /dev/shm、暂存目录在 /tmp），不改代码时复现出与服务器上一模一样的报错，修好后更新成功。
- 注意：1.2.6 之前所有版本（1.2.4、1.2.5）的 Bot 都无法自更新到 1.2.6（跑更新的就是有 bug 的那份代码），所以 1.2.6 需经 `5gpn-ctl --upgrade`（从源码构建、直接写目标路径，不走跨设备 rename）装上；装好后 Bot 的检查更新对后续版本即恢复正常。

## 1.2.5 — 2026-11-29

全面审查后的一批修复：升级静默不换版本、安装器不写 `public_gateway_ip`，以及文档里一批过时说法与错数。

- 升级：`5gpn-ctl --upgrade` 之前只校验目标提交、不碰源码目录，旧二进制配新 `PGW_COMMIT` 也会“升级完成”却仍跑旧版（1.2.3 事故）。现安装与升级都在构建前把源码准备到目标提交（干净检出 fetch + 检出，脏树/非 Git 树用干净克隆替换、旧树归档），没法准备就大声失败；安装器正式接上 Git runner。回归测试钉死构建前准备源码与准备失败即报错。
- 安装：安装器检测到公网 IP 却只写 `/etc/mosdns/.public_ip` 状态文件，从不写 `dns.public_gateway_ip`，全新安装的公网 DoT 会合成不可达的 172.22.0.1（之前每次都要手工补）。现三处补齐：迁移时公网 IP 进 `public_gateway_ip`（不再进 `GatewayIP`）、已迁移配置里旧 `GatewayIP` 的值保留进 `public_gateway_ip`、安装/升级时现有配置缺失该字段就用检测到的公网 IP 补上；三个回归测试钉死。
- 可靠性：热重载失败走重启兜底时，重启返回 0 就报“已切换”——现重启后校验网关真的起来了，没起来就报错（Bot 与 CLI 两处）；Bot 自更新只做健康检查，现换完二进制后跑 `5gpn-go version` 核对版本号，对不上就回退（贴错标签/缓存旧包不再谎报“已更新到 vX.Y.Z”），换二进制中途恢复失败也不再静默丢弃。
- 清理：删掉无调用者的 `DecideMode`、`CheckRuntimeComplete`、`StageDeploy`（`PrepareSource` 已接线，不再是死代码）；`ReadInstalledCommit`/`ReadAttempt` 是标记读取接口，保留。
- 文档：手动安装与“检出再升级”都补上 `PGW_COMMIT`（不设时通过 git 解析 `main`）；升级一节不再说“重跑安装命令”（会被拒绝），改为 `5gpn-ctl --upgrade` 或 Bot 检查更新；去掉不存在的落地节点提问（4 个问题，`PGW_NODE` 只走环境变量）；删掉不存在的 `cmd/quic-proxy`（QUIC 由 `5gpn-go` 进程内提供）；包数 27 改为 29 个 internal 包 + 2 个 cmd 包；“单二进制”改为“单模块、多二进制”；低内存阈值 1 GB 改为约 1.3 GB；Token 输入与汇总的描述按实际行为修正（输入时可见、逐条确认时隐藏、汇总里显示）；规则类型补上 `IP-CIDR6`；`docs/GUIDE.md` 改名为 `docs/MANAGEMENT.md`；根目录含真实服务器信息的 8 份工作笔记移入 git-ignored 的 `notes/`，永不推送。

## 1.2.4 — 2026-11-29

修热重载在全新安装上永远失败的 bug：没有自定义规则时网关没有 rules.conf，SIGHUP 重载在编译规则表时直接报错，Bot 里加出口、切出口后新出口的桥接起不来，国际流量被 fail-closed 全丢掉（2026-11-29 晚国外断网，HKBN-WTT 30 分钟内被丢 10766 次）。重启网关可临时恢复。

- 网关：没有 rules.conf 时规则表照常编译（内置默认规则 + 按当前出口合成 FINAL），热重载不再报错；回归测试钉死无规则文件时的编译与重载（重载成功、新出口桥接启动、未命中流量走新出口）。

## 1.2.3 — 2026-11-29

Bot 自更新打通，健康监控去除，文档重写。一键安装从此装到最新版。

- Bot：健康监控彻底去除（监控采样在网关进程，Bot 里永远显示未接入；出口抖动的告警不再发）；5GPN 管理里“更改国际 DNS”“更改国内 DNS”合并成一个“更改 DNS”；“日志”按钮删除（日志直接在服务器上查），原位置改为“检查更新”——查 GitHub 最新 release，有新版一点即升级，网关与 Bot 一起重启到新版本，失败自动回退，更新完 Bot 发完成通知；Bot 第一次启动时主动把操作面板发给每个管理员。
- 文档：README 从 279 行瘦身到 157 行，分流与 Bot 两节按现状重写（单一策略引擎 + 默认出口，无 smart；GEOSITE 废弃、GEOIP 只留 CN；应用 DIRECT = 经网关直拨），修正一批过时数字与路径。
- 安装器：Bot Token 提问去掉“输入时会显示，请核对”。

## 1.2.2 — 2026-11-29

一键安装修好：`install.sh` 钉住的 v1.2.1 预编译安装器仍带 certbot 已删的 `--manual-public-ip-logging-ok` 参数（certbot ≥ 2.0 不认），全新服务器上安装必在“配置域名与 TLS 证书”阶段失败。本版从 main 重新发版，预编译安装器已不带该参数。

- 源码目录校验不再硬拒：`/opt/5gpn-source` 已存在但不在钉住的提交上时（例如之前手动装过 main），脚本改为把它更新到钉住的 release 提交再继续；只有工作区有未提交改动时才拒绝。
- 安装器：证书参数去掉 `--manual-public-ip-logging-ok`；Bot Token 输入不再隐藏（汇总里正常显示）；去掉落地节点提问（4 个问题）。

## 1.2.1 — 2026-11-29

全量 Go 重写（1.2.0）的稳定版：分流、数据面、出口管理与 Telegram Bot 的一系列修复与重写。

- 分流按 5gpn-next 重写：单一策略引擎 + 默认出口，`smart` 模式删除；应用分流 DIRECT 改为经网关直拨（proxy:DIRECT），站点看到服务器 IP；规则动作规范化为 direct/block/proxy/proxy:<出口>，策略映射文件废弃；GEOSITE 废弃，GEOIP 只留 CN；改应用分流、改自定义规则、改出口后均通知网关重载。
- 数据面：Go TCP/QUIC 接管 + sing-box 协议桥；公网源放行（不再写 nft 公网 drop，重启自愈；TCP/QUIC 接管准入放开）；DIRECT 拨号超时 10 秒 + 超时重试一次；DoT 公网源与 172.22 源走同一策略流程，合成网关 IP 改用 `public_gateway_ip`。
- 出口：存储迁至 `/var/lib/5gpn/exits`；添加时端到端验证 + 失败回滚；Bot 切换走验证门并触发网关重载；出口 IP 改为经当前出口实测回显；`link` 状态改为实测桥端口。
- Bot：启动时加载缓存规则集，应用清单不再误报“清单未下载”；添加/切换失败回显真实原因；应用详情支持“设为默认出口”。

## 1.2.0 — 2026-11-28

全量 Go 重写：Shell（约 7000 行）、Python（约 6500 行）、PowerShell（约 300 行）实现全部由 Go 替代，对外接口不变（`5gpn-ctl` 选项、配置文件路径与格式、端口、Telegram Bot 菜单、规则语法均保持原样）。版本号由 1.1.23 按 minor 递增至 1.2.0：内部架构整体替换，但无对外破坏性变更，故不升 major。

- 管理层 12 个里程碑模块（M1–M12）全部完成：基础库（`internal/logx`）、节点 URI 解析（`internal/node`，13 种方案全覆盖）、规则/规则集/策略（`internal/rules`、`internal/ruleset`、`internal/policy`、`internal/runtime`）、原生 Go DNS 分流管线（`internal/dns`）、出口管理（`internal/egress`、`internal/manage`）、Telegram Bot 全量（`internal/bot`、`internal/apps`，12 个应用快捷分流）、入站代理与 QUIC（`internal/ingress`、`internal/quic`、`internal/whatsapp`）、证书（`internal/cert`）、主机与服务（`internal/host`、`internal/service`）、iOS 描述文件（`internal/profile`）、旧配置迁移（`internal/migrate`）、安装器与管理 CLI（`internal/install`、`cmd/5gpn-ctl`，26 个选项）。
- 数据面改为 Go 接管 + sing-box 协议桥（M13，路线 ii）：Go 网关直接监听 `:80`/`:443` TCP，peek SNI/Host 还原目标后按域名重新拨号；QUIC 由进程内 `internal/quic` 服务处理 `:443` UDP；sing-box（锁定 `1.14.5`，SHA256 校验）只做每出口一个 SOCKS5 协议桥（`5gpn-singbox@.service`）。不用 TUN，不用 mihomo；mosdns、sniproxy、wa-shim、`quic-proxy.service`、`5gpn-mihomo@.service`、`5gpn-exit.service` 全部退役。`lib/quic-proxy.go` 已移入 `cmd/quic-proxy`，仅保留作诊断工具。
- DNS 改为原生 Go 分流管线：DoT `:853` 与 `/etc/mosdns/certs/` 路径不变，GFWList/ChinaList、域名覆盖集、AAAA 与 HTTPS/SVCB 拒绝、APNs/Gmail 真实地址例外等分流语义与旧 mosdns 模板一致。
- 三项裁决落实：D30——改规则或策略映射后，仅当当前出口是 `smart` 且 `5gpn-go.service` 正在运行时才重启 `5gpn-go.service`；D23——规则命中但分类无法解析时连接直接丢弃（fail-closed），绝不回落 DIRECT；证书续期——网关在 `:80` 直接应答 ACME http-01 挑战，续期不停服。
- 旧代码退役：Go 运行时不再引用或执行旧 Shell/Python 实现（`scripts/verify-go-migration.sh` 以 grep 禁令覆盖 `tgbot.py`、`mihomo-router-config.py`、`5gpn-mihomo@smart`、`smart.yaml`）；`install.sh` 与 `lib/` 旧脚本不再参与安装与运行，仅保留 `install.sh` 作迁移回滚入口。`lib/` 旧文件的物理删除随 M14 收尾。
- 单一 Go 模块、单二进制部署：`5gpn-go`（网关运行时）与 `5gpn-ctl`（管理 CLI）均由同一模块构建，统一配置为 `/opt/5gpn/etc/5gpn-go.json`，旧配置经 `5gpn-go migrate` 迁移；项目版本在 Go 代码内的唯一来源为 `internal/version`（与根目录 `VERSION` 保持一致，不再多处各写各的）。
- 不在范围内：Web 面板与广告拦截本次仍不做。

## 1.1.23

- 补齐参考 5gpn-next 的应用快捷分流：新增常用应用目录，可为 Google、YouTube、ChatGPT、Claude、Gemini、Netflix、Spotify、TikTok、X、Meta、GitHub、Steam 快速选择默认出口、指定出口、手机直连或拦截。
- 应用快捷设置复用现有 `rules.conf`、mihomo 预检和事务回滚，不引入 Web 端或第二套配置系统。

## 1.1.22

- 参考 5gpn-next 重构 Telegram 分流与出口界面：出口总览进入单出口详情，支持测试、设为默认、重命名、删除；隐藏内部 `smart` 出口概念。
- 分流页改为规则列表、添加/删除规则、规则集状态、内置规则和更新入口，保持现有 emoji 风格与底层规则格式，不引入 Web 端。

## 1.1.21

- 重构智能分流规则校验：保持现有规则/出口/Bot/UI 兼容，强化 first-match 语义，要求 `FINAL` 位于末尾，规范化域名与 CIDR，并拒绝无效值和控制字符。

## 1.1.20

- 修复 sniproxy 重建时复用无 libudns 对象文件的问题，强制删除旧 C/Libtool 对象并显式启用 libudns。
- 修复低内存安装后 `/opt/5gpn/bin` 目录权限过严导致 `pxout` 无法执行 quic-proxy 的问题。

## 1.1.19

- 兼容 Debian 13 已移除 `libpcre3-dev` 的环境：若系统没有 PCRE1，安装器会下载固定 SHA256 的 PCRE 8.45 源码并本地构建验证，再继续编译 sniproxy。

## 1.1.18

- 修复 Debian 13 安装 sniproxy 时错误使用 `libpcre2-dev` 的问题；固定版 sniproxy 依赖 PCRE1，现在统一安装 `libpcre3-dev`。

## 1.1.17

- 修复 Debian 13 sniproxy 构建缺少 gettext 提供的 `lib-prefix.m4` / `lib-link.m4` 系统宏问题；Debian 与 RHEL 系依赖现在显式安装 `gettext`。

## 1.1.16

- 修复 Debian 13 sniproxy 构建缺少系统 Autotools 宏搜索路径的问题；`aclocal` 现在同时加载项目 `m4` 和 `/usr/share/aclocal`，可正确展开旧版 `AC_LIB_*` 宏。

## 1.1.15

- 修复 sniproxy 重试时将安装器上一轮生成的 `ltmain.sh`、`m4/*.m4` 等未跟踪构建文件误判为源码修改，导致每次重试都在清理前退出的问题。
- 仅删除明确的 Autotools 生成文件后再执行源码洁净检查，保留真实源码修改的安全拒绝行为。

## 1.1.14

- 修复 sniproxy 构建重试时复用旧 `aclocal.m4`、`configure` 和 `config.log`，导致已初始化宏仍被旧生成结果覆盖的问题；重试前现在清理 Autotools 生成缓存，并显式使用项目 `m4` 宏目录。

## 1.1.13

- 修复首次安装中途失败后留下 `.install-attempt` 或域名输入时，重复执行安装器误判为旧安装并进入升级前置检查的问题；不完整运行时现在会保留输入并重试首次安装。

## 1.1.12

- 修复 Debian 13（Autoconf 2.72）首次安装 sniproxy 时未初始化旧版 libtool/aclocal 宏，导致 `AC_LIB_*` 宏未定义、`configure` 生成失败的问题。
- 增加固定 sniproxy commit 的 Debian 13 兼容构建回归检查。

## 1.1.11

- 重构 README 结构：将快速安装、客户端接入、日常管理、升级排障、安全边界和文档导航分区，保留现有端口、防火墙、权限与能力边界说明。

## 1.1.10

- 将 iOS 描述文件名称、组织名称和下载页统一为 `5GPN-X`，补充仅蜂窝网络启用 DoT、Wi‑Fi 自动停用的说明。
- 修复 Bot 后台界面任务异常时无法正常收尾的问题；二维码返回流程不再持有状态锁进行 Telegram 网络请求，减少网络抖动导致的卡死表现。

## 1.1.9

- 补齐 CI 对实际参与部署的 `lib/host-setup.sh` 的 ShellCheck 覆盖，避免主机调优与防火墙模块绕过远端静态检查。

## 1.1.8 — 2026-10-30

- 修复 iOS Mail 使用 Gmail/Googlemail 的 IMAP、SMTP 或 POP 时，邮件服务器被透明网关合成地址而无法访问的问题；`imap/smtp/pop.gmail.com` 及对应 `googlemail.com` 主机名现在解析真实地址，供 TCP/993、465、587、995、110、143 直连。网关仍不开放这些邮件端口。
- 增加 Gmail 邮件端点解析和策略优先级回归测试。

## 1.1.7 — 2026-10-30

- 修复现代浏览器和 iOS 查询 HTTPS/SVCB（QTYPE 65/64）记录时，使用 `ipv4hint` 真实地址绕过透明代理的问题；网关现在返回 NOERROR/NODATA，强制回退到网关 A 记录。保留 ChinaList、显式直连和 APNs 的域名优先级处理。
- 增加 HTTPS/SVCB 分流策略回归检查。

## 1.1.6 — 2026-10-30

- 修复已安装的自包含 `5gpn-ctl --upgrade` 在自身 `/opt/5gpn/bin/lib` 目录上重复安装文件时报 `same file` 并中止的问题；源代码目录升级与自包含运行时升级均保持幂等。

## 1.1.5 — 2026-10-30

- QUIC 代理支持 draft-29（`0xff00001d`）的 Initial Salt，修正长包头保护掩码为低四位。
- 按偏移重组单个 Initial 内的乱序 CRYPTO 帧，正确处理 PING/PADDING 和 ACK，拒绝缺口、冲突重叠及超界输入；保持转发数据原样不变。修复现场 iOS TikTok API 握手被丢弃的问题，不声称跨数据报 ClientHello 重组或所有手机功能已验收。
- 增加合成 v1/draft-29、损坏/截断包及帧边界回归测试，不公开手机抓包。

## 1.1.4 — 2026-10-30

- 修正 iOS APNs 域名被默认合成为网关 IP 的链路缺口：`push.apple.com` 及其子域默认返回真实地址，不再把 TCP/5223 推送连接送到只代理 HTTP(S)/QUIC 的网关。保留显式 block/direct/proxy 覆盖优先级、公网客户端行为和 IPv4-only 策略；不新增监听或防火墙放行。
- 将性能档过短的 TCP conntrack 已建立连接默认超时从 30 秒提高到 24 小时；升级仅迁移已知旧默认并校验运行值，失败恢复文件和运行参数，保留用户自定义值。
- 增加 APNs DNS 行为与升级回滚测试。设备网络仍需能直达 Apple TCP/5223 或 443；这些代码修正不等同于已完成手机锁屏推送的现场验收。

## 1.1.3 — 2026-10-13

- 修复历史安装留下的非 Git `/opt/5gpn-source` 源码目录无法升级的问题：先准备并校验干净源码，再将旧源码目录保留到带时间戳的备份目录，不删除运行配置。
- 增加非 Git 源码目录升级回归测试。

## 1.1.2 — 2026-10-13

- Telegram 主菜单固定显示两行：`5GPN-X` 和 `选择一个操作：`，不再在标题中显示版本号；按钮和操作逻辑不变。
- 更新菜单文案回归测试；版本号仅在项目版本文件和文档中维护，不随版本更新添加回菜单。

## 1.1.1 — 2026-10-12

- 出口检查区分 TCP 未连接、DNS 解析失败、超时和 UDP 未测试；TCP 成功不再暗示代理认证成功，节点地址作为参数传递而非拼接 shell。
- 出口 IP 查询总预算缩短至 6 秒，校验 IPv4 输出；后台查询期间允许返回菜单，保持修改操作繁忙保护。
- 控制台和普通异步回复不再在持有 generation 锁时执行 Telegram 网络请求，避免慢请求阻塞导航。
- 同步项目版本、README 和 Bot 主菜单；补充出口探测与慢请求回归测试。

## 1.1.0 — 2026-10-10

- 简化 README 的安装主路径，将无交互安装、升级细节和失败排查集中到 [安装与排障指南](docs/INSTALL.md)。
- 将出口、分流、Bot 和配置参考移入 `docs/GUIDE.md`，补充模块职责与本地检查说明；修正帮助中的旧防火墙描述。
- 统一项目展示版本为 `1.1.0`；安装行为和公开管理命令保持不变。

## 0.0.10 — 2026-10-10

修复 ChinaList 顶级后缀被误判为非法域名导致旧安装离线升级在 `domain-cache` 阶段失败的问题：ChinaList 专用缓存校验允许 `cn`、`top`、`wang` 与 Punycode 单标签后缀，覆盖在线解析、下载失败缓存回退、`--offline` 和 `--render-only`；不放宽本地域名附加列表、用户覆盖规则及 GFWList 校验。离线完整保留原列表，不过滤丢弃规则、不联网替换；非法缓存报行号但不打印内容。增加回归及隔离测试，并修正 DNS 重写测试的临时运行目录、服务 mock 路径和锁隔离。

## 0.0.9 — 2026-10-10

仅保留 `install.sh` 安装入口：引导、固定提交源码暂存、旧安装升级及失败标记逻辑整合到同一个脚本，删除旧的独立引导文件。修复旧安装缺少 `.public_ip` 且路由查询失败时 DNS 渲染提前退出、无法使用已有回退地址的问题；为 DNS 事务增加不输出配置内容的失败阶段诊断。保留离线缓存校验、失败回滚与服务状态保护。

## 0.0.8 — 2026-10-10

将推荐的一键安装命令切换为 `curl .../install.sh | sudo bash`。原始管道入口会固定解析 `main` 提交并下载对应引导器，再复用源码暂存、旧安装升级、参数转发和 `/dev/tty` 处理；完整 checkout 和已安装的自包含 CLI 保持直接运行，避免递归引导。

## 0.0.7 — 2026-10-10

修复旧安装升级失败时日志只有启动行的问题：升级记录固定失败阶段和退出码，离线规则缓存缺失或无效时明确报错并安全回滚；规则渲染先完成，避免升级中途提前重启 mosdns。独立 `--offline` 规则更新仍保留原有重启行为。

## 0.0.6 — 2026-10-10

统一 AAAA 为 IPv4-only 代理策略，强化 `proxy-domain`、QUIC SNI/DNS、规则事务更新与失败回滚；升级迁移 managed 模板和默认规则，同时保留运行数据、证书、出口、Bot 状态及服务停用状态。

## 0.0.5 — 2026-10-10

删除出口前拒绝删除仍被分流规则或分类策略引用的出口，避免留下无法生成配置的悬空引用。

## 0.0.4 — 2026-10-10

一键升级遇到有本地源码修改时，会先将旧源码以 root-only 时间戳备份保留，再原子发布干净提交；检出、备份或发布失败不会静默丢弃旧源码。非 Git 源码目录仍明确拒绝覆盖，并加强源码路径安全校验。

## 0.0.3 — 2026-10-10

一键安装入口现在自动区分首次安装、旧版/历史非 Git 安装升级和当前版本无需升级；升级仅部署程序代码并保留 domain、DNS、exits、rules、证书及 Bot 状态。安装提交标记、失败诊断状态和 root-only 升级备份已加入；`--status` 等管理参数不会误触发安装。

## 0.0.2 — 2026-10-10

菜单精简与安装入口修复。

- Telegram 主菜单不再显示版本号；修复 iOS 二维码旧返回回调影响新操作、页面状态无界增长等问题。
- 一键安装默认解析 `main` 的完整 SHA 后检出，并保留 `PGW_COMMIT` 固定覆盖；支持 `curl | sudo bash`，不修改检出源码权限。
- Telegram 安装设置在管道输入下从 `/dev/tty` 读取，并拒绝无效管理员 ID 或配置读取错误，避免清空已有授权。

## 0.0.1 — 2026-10-10

首次为既有项目引入补丁版本号；此前没有独立项目版本，不追溯虚构历史版本。

- iOS 二维码与主菜单双向切换：发送成功后删除原菜单，旧消息回退到无按钮提示；返回恢复菜单，支持进程重启，删除失败明确提示。
- 固定提交的一键安装入口，源码默认使用 `/opt/5gpn-source`，不删除旧非 Git 运行目录。
- Bot 更新安全读取现有 Token/管理员 ID，保留额外环境设置并实际重启服务。
- README 使用已安装的管理命令路径，增加固定提交更新指引。
