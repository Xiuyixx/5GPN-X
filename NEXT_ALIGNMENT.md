# 5gpn-next 参考笔记（非目标架构）

> 口径（2026-11-28 用户明确）：`w0ven/5gpn-next` 只是**参考**，不是目标架构。
> 我们的目标仍是自己的 Go 重写（`REWRITE_PLAN.md`，sing-box 子进程方案 A 维持），
> 遇到问题时才对照 5gpn-next。本笔记回答我们重写里待解决的问题，不写成“要改成 5gpn-next 那样”。
>
> 参考源：`~/workspace/5gpn-next`（`w0ven/5gpn-next`，Go 27,135 行，单二进制 `cmd/5gpnd`），只读通读，未运行代码。
> 我方现状：`~/workspace/5gpn-x`，`REWRITE_INVENTORY.md`（417 行）、`REWRITE_PLAN.md`、`DATAPLANE_SPIKE.md`；
> 管理层 12 个模块已完成，Go 代码约 38,594 行（19 个 `internal/` 包），M13 数据面、M12 安装器、M14 验收待开工。
> 注意：`REWRITE_INVENTORY.md` 部分记载已过期（称 16 个包、node 仅 ss、dns 无管线、bot 仅两菜单），
> 以代码现状为准，清单仅作源行为基准。

---

## 1. 核心答案：ingress 如何还原目标、拨号目标是否改写（回答 spike 缺口）

这是本笔记最重要的一节。`DATAPLANE_SPIKE.md` §4 的发现是：sing-box 1.14.5 的嗅探只把域名写入
`metadata.Domain` 供规则匹配，**拨号目标不改**（`result.Destination` 仍是原始包目标地址）；
若保持“DNS 合成网关 IP + TUN”不变直接换 sing-box，代理出站实际拨的仍是网关 IP，代理流量会断。
5gpn-next 没有这个缺口，原因是**架构不同：它根本不用 TUN/包捕获**。

### 1.1 5gpn-next 的完整链路

```text
DoT 查询 ─► 代理域名 → A 记录改写为网关 IP（TTL 60），同时记录 hint（客户端 IP → 域名）
         └► 直连域名 → 返回真实 IP，手机直连
客户端 TCP 连网关 IP :80/:443 ─► Go 直接监听这两个端口（TCP 接管，非 TUN）
         ├► TLS：peek ClientHello SNI（不消费缓冲）
         ├► HTTP：peek Host 头
         └► 都失败：查 hint 表（该客户端最近一次被改写的域名，30 秒有效）
还原出域名后 ─► Go 按嗅探到的域名 + 端口（443/80）构造拨号目标，重新拨号
         ├► direct：Go 本机直拨该域名
         └► proxy：SOCKS5 CONNECT 把该域名交给本机 mihomo，由 mihomo 代拨
QUIC：UDP :443 接管，解析 Initial 包 SNI（或 hint 兜底），按域名拨 UDP 中继
```

### 1.2 DNS 侧（`internal/ingress/dot/dot.go`，501 行）

- DoT 监听 `:853`（miekg/dns，`tcp-tls`）。只接受 `client_cidr` 来源，其他来源直接 REFUSED，避免变公网开放解析器。
- AAAA / HTTPS / SVCB 一律 NODATA（IPv4-only，与我们一致）。
- 判定顺序：先 `policy.MatchDomainShortCircuit` 纯域名短路判定（见 §1.5）——
  广告/`block` 直接回 NXDOMAIN（不向上游泄露查询）；明确命中代理规则的境外域名**直接改写网关 IP，免去上游查询**；
  只有命中显式 `direct` 或未命中任何域名规则（需靠 GEOIP 区分）时才向上游解析。
- 只有 `ActionDirect` 且 `Index >= 0`（命中了明确规则，不是 FINAL 兜底）才返回真实 IP；
  FINAL 的 `direct` 语义是“国外未命中流量从网关本机公网 IP 出去”，必须改写到网关，否则国外域名会被手机在国内蜂窝上直连而全挂。
- 改写时调 `OnRewrite(client, qname)` 记录 hint；上游用**并发竞速**（全部上游同时查，取最先成功者），
  本地有界 TTL 缓存（4096 条）+ singleflight 合并；`OnResponse` 只在响应成功写回客户端后才回调（广告“成功拦截”口径的来源）。

### 1.3 TCP 接管（`internal/ingress/sniff/sniff.go`，705 行）——拨号目标在这里被改写

- `Server.ListenAndServe` 在 `:443`（TLS）与 `:80`（HTTP）直接监听。客户端连的是网关 IP（DNS 合成的结果），
  连接落到 Go 进程手里，而不是进 TUN。
- `peekHost`：TLS 解析 ClientHello 的 `server_name` 扩展；HTTP 解析 Host 头；**只 peek 不消费**
  （`bufio.Reader.Peek` + 池化 8KB reader，首包稍后原样写给出站连接）。
  目标端口只由协议决定（TLS→443，HTTP→80），**不采信 Host 头里的端口**（防 `Host: 127.0.0.1:9095` 借网关访问任意端口）。
- 嗅探失败时用 `HintLookup(clientIP)` 兜底（见 §1.4）；仍失败则丢弃并计数（`NoHost`），不猜测转发。
- **关键代码**（`handle`）：

```go
target := net.JoinHostPort(host, port)          // host = 嗅探到的域名，port = 443/80
dec := s.Policy().MatchContext(ctx, policy.TargetFromHostPort(host, port))
dialer := reg.Direct()                          // 或 reg.Get(dec.Egress)
up, err := dialer.DialContext(dctx, "tcp", target) // 拨的是嗅探到的域名，不是网关 IP
```

  拨号目标就是嗅探到的域名。**网关 IP 只作为入站目的地，从不作为出站拨号目标。**
  所谓“嗅探改写拨号目标”，在 5gpn-next 里不是某个嗅探器选项，而是 ingress 自身的工作方式：
  入站连接终结在 Go 进程，出站是 Go 重新发起的一次全新拨号，目标自然就是还原出的域名。
- 其他要点：并发上限 1024（超限直接关连接，防 OOM）；ClientCIDR 应用层校验（防火墙是第一层，这里是第二层，
  防宿主 INPUT 默认放行时退化成公网开放代理）；`:80` 入口兼应答 ACME http-01 挑战（续期不用停服）；
  拨号上下文包 `egress.PublicOnly(ctx)`（防拨号目标解析回网关自身形成环路，见 §2.4）。

### 1.4 DNS 线索表（`internal/ingress/hint/hint.go`，96 行）

- `hint.Store`：`map[客户端 IP][]entry{host, at}`，TTL 30 秒，每客户端最多保留最近 8 个域名，最多 4096 个客户端（有界，防伪造源地址撑爆内存）。
- `Add(client, host)`：DoT 改写 A 记录时由 `OnRewrite` 回调记录；`Lookup(client)`：返回最近一次未过期的域名，**不消费线索**（同一 App 可能对同一域名开多条连接）。
- 定位：只作 SNI/Host 嗅探失败后的兜底（WhatsApp Noise 这类无 SNI 私有协议），**绝不覆盖显式嗅探结果**；
  同一客户端在窗口内查多个代理域名时可能取错，这是明确接受的启发式误差。

### 1.5 QUIC 接管（`internal/ingress/quicfwd/quicfwd.go`，671 行 + `quicsni/sni.go`，641 行）

- UDP `:443` 监听。`quicsni.Decoder` 从 QUIC Initial 包解出 SNI（处理分片 ClientHello、版本协商回复）；
  无 SNI 且达到最大 Initial 包数时用 hint 兜底；无法还原则丢弃并计数。
- 还原出域名后同样构造 `target := host:port`，策略判定后 `egress.DialUDPVia(ctx, d, target)` 拨 UDP 中继
  （Direct 直接 UDP 拨号；SOCKS5 用 UDP ASSOCIATE），握手期数据报按序缓冲后补发，随后进入无锁快路径中继。
  QUIC 也拨真实目标，不存在 TUN 式“拨号目标不改”的问题。
- 上限 512 并发会话、90 秒空闲超时、janitor 清理（注释里有生产 OOM 事故复盘：旧值 4096 会话的内核缓冲上界 1664MB 顶破 512MB cgroup）。

### 1.6 对我们 spike 缺口的结论（本笔记的核心参考价值）

- **缺口只在“TUN + DNS 合成网关 IP + sing-box 嗅探”这个组合下存在。** 5gpn-next 证明了另一条路：
  DNS 照样合成网关 IP，但 ingress 是 TCP/UDP 接管而非 TUN，Go 自己按嗅探域名重新拨号，缺口自然消失。
- 对我们 M13 的两条解法路径（本笔记不拍板，M13 开工前定）：
  - **路径（i）维持计划 A（sing-box 子进程 + TUN）**：则 spike 的（a）改 DNS 合成策略（返回真实解析 IP）、
    （b）FakeIP、（c）先做真机实验，三选一仍待定；TUN 的 `address` 是否必填、REJECT 语义等遗留项也仍在。
  - **路径（ii）借鉴 5gpn-next 的 ingress 模型**：Go 自己做 TCP :80/:443 接管（SNI/Host 嗅探 + hint 兜底）
    与 QUIC 接管，sing-box 从“TUN 数据面”降格为“SOCKS5 协议桥”（只需 socks 入站 + 出站，不需要 TUN 入站、
    不需要 sniff 规则、不需要 route 里按嗅探域名匹配），DNS 合成网关 IP 可以原样保留，缺口消失。
    这条路我们已有雏形可扩展：`internal/ingress`（SNI 代理 + fallback 表 + HTTP/TLS 监听）、
    `internal/whatsapp`（TCP/443 shim）、`cmd/quic-proxy`（QUIC Initial 解密取 SNI）。
    代价：入站从内核 TUN 改为 Go 用户态接管，TCP/UDP 行为与现有 mosdns/sniproxy/wa-shim 体系的等价性需逐项验证；
    且 sing-box 的 `.mrs`→`.srs` 转换在路径（ii）里不再需要（规则在 Go policy 引擎里），但协议映射（spike §2）仍然适用。
- 无论走哪条路，以下机制都值得直接借鉴（见 §6.3）。

---

## 2. 出口 / mihomo 是怎么接的（对照我们的 sing-box 子进程方案 A）

### 2.1 Go 只实现两种拨号器，协议栈全在 mihomo

`internal/egress/egress.go` 包注释原文：

> 设计取舍：本包只负责“把连接送出去”，协议实现交给 mihomo。
> 我们通过 SOCKS5 与 mihomo 对接，因此绝不 fork mihomo，避免长期 rebase 负担（moooyo/5gpn 的教训）。

- `Direct`：`net.Dialer` 直拨（`DialTimeout=4s`，`KeepAlive=30s`），拨前自连接防护 + 公网字面量防护 + IPv6 快速失败。
- `Socks5`：手写 SOCKS5 CONNECT（仅 NO AUTH，域名/IP/IPv6 三种地址类型），拨到本机 mihomo 监听端口，
  由 mihomo 代拨真实目标。含首字节看门狗（`FirstByteGuard`，IPv4 6 秒、IPv6 2 秒；
  因为 mihomo 会先乐观回复 CONNECT 成功再连上游，上游不可达时静默挂死，必须靠首字节超时兜底）、
  坏目标缓存（`badCache`，最近确认无响应的目标直接快速失败，Meta 多 edge 场景的关键）、
  IPv6 端到端探测（`ProbeSocks5IPv6`：必须完成一次真实 TLS 握手才算有 v6 能力，只看 SOCKS 应答会假阳性）。
- `Registry`：按名注册/取出口，找不到回退 DIRECT；`HasProxy` 区分“真有落地节点”与“只能本机直出”。
- UDP：`internal/egress/udp.go`——`Direct.DialUDP` 直接拨；`Socks5.DialUDP` 用 UDP ASSOCIATE + 中继封装。

### 2.2 mihomo 的部署与生命周期（`internal/node/mihomo.go` + `internal/manage/manage.go`）

- **定位**：mihomo 仅作为出口协议栈，只监听本机 SOCKS5，不接管任何流量，分流决策全部由 5gpnd 完成。
- **配置生成**：`Node.MihomoConfig(socksPort)` 渲染极简 YAML——`mixed-port: 0`、`socks-port: <端口>`、
  `allow-lan: false`、`bind-address: 127.0.0.1`、`mode: rule`、`log-level: warning`、`ipv6: false`、
  单个 `proxies` 条目（名固定为 `node`）、`proxy-groups: PROXY select`、末尾 `PrivateRejectRules`
  （私网/回环/链路本地/云元数据 `REJECT,no-resolve` + `MATCH,PROXY`；`no-resolve` 是关键，
  否则 mihomo 遇到域名先调本机系统 DNS，会被 GFW 抢答的 `127.0.0.1`/`0.0.0.0` 毒丸地址误触发 REJECT）。
- **节点 URI 解析**：`internal/node/parse.go` 支持 ss / vless / trojan / hysteria2 / vmess / socks5 / http / tuic
  （`5gpnd node-config -link <文件> -out <文件>` 由分享链接生成 mihomo YAML；不含 WireGuard 解析）。
  渲染字段覆盖 TLS（SNI、skip-cert-verify、指纹、ALPN）、传输（ws/grpc/tcp）、Reality（`public-key`/`short-id`）、
  `flow`、Hysteria2/TUIC 参数；YAML 字符串经 `yamlStr` 转义防注入。
- **每出口一个独立 mihomo 实例**：systemd 模板单元 `mihomo-5gpn@.service`
  （`ExecStart=/usr/local/bin/mihomo -d /var/lib/mihomo-5gpn/%i -f /var/lib/mihomo-5gpn/%i/config.yaml`，
  `MemoryMax=192M`），实例名 `mihomo-5gpn@<出口名>.service`，首个节点固定叫 `node`（SOCKS 7891）。
  配置在 `/var/lib/mihomo-5gpn/<出口名>/config.yaml`（0600）。
- **生命周期**（`Manager.AddEgress/RemoveEgress`）：新增时 `node.Parse` → `ensureMihomo()`（缺二进制时从 GitHub
  下载安装，见下）→ 端口分配（7891 起，取已有最大端口 +1 再 `freeLocalPort` 探测空闲，防删后重加撞端口）
  → 写配置 → `ensureMihomoUnit()`（模板单元不存在或内容过时则经 `config.WriteFileSandboxSafe` 写入并
  `daemon-reload`）→ `systemctl enable --now` → **端到端验证**（经该 SOCKS5 真实发 `GET /generate_204`，
  失败则 `disable --now` + 删目录回滚）→ `ProbeSocks5IPv6` 登记能力 → 落盘热重载。
  删除时 `systemctl disable --now` + 删目录 + 配置里移除出口并回落 FINAL。重启无单独方法，
  只在 `StripMihomoController()`（去掉旧版配置里的无密码控制接口并补私网 REJECT 规则）后 `try-restart`。
- **mihomo 二进制获取**：`MIHOMO_VER="v1.19.29"`（`install.sh` 与 `manage.go:ensureMihomo()` 两处硬编码一致），
  `https://github.com/MetaCubeX/mihomo/releases/download/v1.19.29/mihomo-linux-<amd64|arm64>-v1.19.29.gz`，
  落地 `/usr/local/bin/mihomo`。**无 SHA256 校验**（只 `mihomo -v` 冒烟检查；安装器只在用户填了节点且二进制缺失时下载；
  运行期 `AddEgress` 里 `ensureMihomo()` 同样按需安装）——与 `5gpnd` 本体强制过 `SHA256SUMS` 校验形成对比，
  这是个明确缺口，**我们不要学**（我们的 mihomo 1.19.28 / mosdns 5.3.4 都是 SHA256 锁定）。

### 2.3 与我们的方案 A 的对照

| 维度 | 5gpn-next（mihomo 子进程） | 我们（sing-box 子进程，方案 A） |
|---|---|---|
| Go 拨号器 | Direct + SOCKS5（手写） | Direct + SOCKS5（已有，`internal/egress`） |
| 协议栈 | mihomo 子进程（每出口一实例） | sing-box 子进程（M13 `internal/dataplane`，未建） |
| 桥接方式 | SOCKS5 CONNECT，Go 把嗅探到的域名交给 mihomo | 同款模型：sing-box 需 socks 入站；Go 把目标交给 sing-box |
| 配置生成 | `Node.MihomoConfig` 渲染极简 YAML | M13 生成 sing-box JSON（spike §2 协议映射已验证） |
| 实例管理 | `mihomo-5gpn@.service` 模板单元 | 计划为 `5gpn-singbox@.service` 替代 `5gpn-mihomo@.service` |
| 版本锁定 | v1.19.29，**无 SHA 校验**（缺口） | 1.14.5，SHA256 已钉死（amd64 `ca57e405…`、arm64 `1bd0560b…`，上游无校验文件，哈希写死在代码里） |
| 规则/分流 | 全在 Go policy 引擎；mihomo 配置只有私网 REJECT + MATCH,PROXY | 同款思路：规则在 Go，sing-box 只做协议栈；但计划 A 目前是 sing-box 做 TUN + 规则（见 §1.6 两条路径） |
| 入站 | Go TCP/UDP 接管（无 TUN） | 计划 A 是 sing-box TUN；路径（ii）则与 5gpn-next 同款 |
| WireGuard | **没有**（Go egress 只认 direct/socks5；node 解析无 WG） | 我们有 WG 出口（`ExitFromWireGuard` + `/etc/wireguard/pgw-*.conf` 解析；sing-box 里 WG 是 `endpoints` 而非出站，spike 已验证） |
| 许可证 | mihomo GPL-3.0，独立二进制，5gpn-next 自身 MIT | sing-box 同样 GPL-3.0 独立二进制，我们 MIT 不变；A1（进程内嵌）才触发 GPL-3.0，不在首版做 |

### 2.4 值得借鉴的出口侧机制（不改变架构）

- **自连接防护三层**：`egress.SetGatewayIP/SetGatewayHost` 登记自身；`Direct` 的 `ControlContext`（`guardResolved`）+
  `guardPublicLiteral` 拦截解析回网关的 IP；SOCKS5 在交给上游前拦截网关域名/IP（远端解析时 `ControlContext` 看不到最终 IP，
  必须在 SOCKS 层拦）；拨号上下文 `PublicOnly(ctx)`。背景是生产事故：DoT 改写 + 出站解析回同一地址会连回接管端口形成无限环路，
  瞬间打满 TIME_WAIT 并把 cgroup 内存从 51MB 撑到 511MB 触发 OOM。
- **首字节看门狗 + 坏目标缓存**：上游乐观回复成功时兜底；坏 edge 直接快速失败（Meta 多 edge 场景）。
- **IPv6 能力必须端到端探测**：只看 SOCKS 应答会假阳性；`ProbeSocks5IPv6` 对 Cloudflare/Google/Meta 三个目标做真实 TLS 握手，全部通过才算有 v6。
- **出口登记前做端到端验证**：`AddEgress` 里经 SOCKS5 真实发请求验证整条链路，失败回滚（删实例 + 删配置）。
- **端口分配**：取已用最大值 +1 再探测空闲，不用“数量”推导，删后重加不撞端口。

---

## 3. 5gpn-next 整体架构速览（参考）

- **单二进制** `5gpnd`，子命令：`run` / `probe`（逐层诊断）/ `profile`（生成 iOS 描述文件）/
  `node-config`（分享链接 → mihomo YAML）/ `panel-login`（一次性面板登录链接）/ `check`（静态校验）/ `version`。
- **启动**（`cmd/5gpnd/main.go`，`setup()`）：`config.Load` → `egress.Registry`（direct + socks5）
  → `policy.Engine` → `loadRuleSets`（规则集缓存优先秒起，后台刷新）→ `applyRules`（编译顺序：
  内置私网保护 → 内置 DoH 阻断 → 用户规则 → 广告拦截 → 应用分流 → Google 下载链路修复 → 内置国内直连兜底；
  FINAL 选了代理出口但国内规则未就绪时，运行态先回落 DIRECT 防国内流量误走代理）。
- **运行态**：`gatewayRuntime` 用原子指针整体替换引擎与注册表实现热重载（不复制含 `sync.RWMutex` 的结构体）；
  `manage.Manager` 是 Bot 与面板共用的唯一业务入口；`monitor` 健康监控（出口探测 + 转发埋点 + DoT 上游耗时）；
  `update` 自更新带事务回滚；`trace` 有界 JSONL 诊断日志；`stats` 聚合流量（不存明细）。
- **`internal/` 19 个包**：`apps`（14 个应用清单）、`bot`（Telegram，见 §5）、`certrenew`（证书续期：webroot 切换、过期告警、钩子）、
  `config`（JSON 声明式配置 + 旧版迁移）、`egress`（见 §2）、`fw`（nftables）、`ingress`（`dot`/`hint`/`quicfwd`/`quicsni`/`sniff`，见 §1）、
  `manage`（业务入口，1532 行）、`monitor`（健康）、`node`（URI 解析 + mihomo 配置生成）、`panelauth`（面板认证，见 §4）、
  `policy`（first-match 引擎）、`probe`（逐层诊断）、`profile`（iOS 描述文件）、`qrcode`、`ruleset`（规则集下载/缓存/解析）、
  `stats`、`trace`、`update`（自更新）、`web`（面板，见 §4）。
- **配置与部署**：`/etc/5gpn-next/config.json`（0600，JSON；设计原则是“期望态存配置，reconcile 负责收敛”，
  替代 bash 事务 + 快照回滚）；数据 `/var/lib/5gpn-next/`（rulesets 缓存、`traffic.json`、`health.json`、
  `panel-auth/`、`last-start-version` 等）；日志 `/var/log/5gpn-next/trace.jsonl`；
  systemd：`5gpn-next.service`（`ExecStart=/usr/local/bin/5gpnd run -c /etc/5gpn-next/config.json`，
  `MemoryMax=512M` + 沙箱加固）、`5gpn-next-nft.service`（开机幂等补防火墙）、`mihomo-5gpn@.service`（模板）；
  防火墙 nftables 独占表 `inet fgpn`（仅允许 `client_cidr` 访问网关端口，其余 drop；QUIC 443 按接管开关放行/拒绝）。
- **依赖**：`miekg/dns v1.1.62`、`skip2/go-qrcode`、`golang.org/x/sys`；Go 1.23；许可证 MIT。
- **规则数据来源**：`Loyalsoldier/v2ray-rules-dat`（cn-domain）、`Loyalsoldier/geoip`（geoip:cn）、`anti-AD`（广告，见 §4）；
  规则集下载由 `ruleset.Fetcher` 负责：SHA-256 比对、内容不变不替换不触发重载、失败回退旧缓存（`*StaleError`）、
  单文件上限 64MB、按 `IntervalHours` 检查（广告类 24h，失败后 1h 重试）——这套下载/更新机制是通用的，与广告无关。

---

## 4. 广告拦截与 Web 面板的位置（我们明确不做，仅标记）

### 4.1 广告拦截

- **规则来源**：`internal/config/config.go`——`AdBlockConfig{Enabled, URL, Allowlist, Extras}`，
  默认 `DefaultAdBlockURL = "https://anti-ad.net/domains.txt"`；附加列表 `AdBlockExtras`（8 个：
  xiaomi/huawei/oppo/vivo/samsung/apple/tiktok 来自 hagezi `native.*-onlydomains.txt`，awavenue 来自 AWAvenue 规则）。
- **注入**：`BuiltinAdBlock()` 生成白名单 `DOMAIN-SUFFIX,xxx,direct` + `RULE-SET,ad-block,block`（+ 已开附加列表）；
  `EffectiveRuleSets()` 在 `ad_block.enabled` 时才把 `ad-block`（24h 更新间隔）动态追加，不写入配置文件；
  `applyRules` 里广告插在用户规则之后、应用分流与国内兜底之前（国内 App 的广告域名多在 cn-domain 名单里，放后面就拦不到）。
- **执行与统计**：DoT 里 `ActionBlock` → NXDOMAIN；`stats.AdBlockSuccess` 只在响应**成功写回客户端后**才计数
  （累计次数、每日次数、域名聚合、最近 100 条）；`manage/adblock_extra.go` 含“疑似漏网”（`RecordDNS`/`AdSuspects`/`BlockDomain`）；
  入口在 `internal/bot/adblock.go` 与 `internal/web/web.go` 的 `apiAdBlock`。
- **共用逻辑、不能删（若将来有人想抄这块）**：`policy.ActionBlock` 与 first-match 引擎、`ruleset.Fetcher` 下载/更新全套、
  `dot.go` 的 block 应答 plumbing（`ActionBlock → NXDOMAIN`、`writeResponse/OnDecision/OnResponse`）、
  `BuiltinDoHBlock`（`dns.google` 阻断，是链路修复不是广告，必须保留）。

### 4.2 Web 面板

- **本体**：`internal/web/web.go`（687 行 + `assets/`：`index.html`/`app.js`/`style.css` + 13 个应用 logo），
  路由 `/`、`/style.css`、`/app.js`、`/apps/`、`/login`，API（均 `apiGuard`）：
  `/api/session`、`/api/status`、`/api/adblock`、`/api/rules`、`/api/rulesets`、`/api/egress`、`/api/probe`、
  `/api/health`、`/api/apps`、`/api/apps/check`。
- **认证**：`internal/panelauth/panelauth.go`——一次性 token（10 分钟有效，只能用一次）+ 会话 Cookie（30 天），
  磁盘只存 SHA-256 摘要；`5gpnd panel-login` 子命令供无 Bot 时在服务器上签发链接；Bot 里“面板登录”按钮调同一接口。
- **挂载**：HTTPS 网关根路径（默认 `:20443`，与描述文件下载共用监听），仅 `client_cidr` 来源可达；
  `config.PanelConfig{Enabled bool}`（默认 true）；`gateway.go:httpService.Panel` 字段。
- **删面板时保留**：`internal/manage/` 整个包（Bot 与面板共用的业务入口，面板 API 调的 `Status/AddEgress/SwitchEgress/
  RemoveEgress/TestEgress/Rules/AddRule/RemoveRule/Probe/Apps…` 等接口 Bot 也在用）；防火墙对 `:20443` 的放行
  （描述文件下载与 `/5gpn/stats` 也走它，不是面板专属）。

---

## 5. 对照：我们的重写 vs 5gpn-next（供参考，不对齐）

### 5.1 思路一致、已对齐的（不用改，互相印证）

- 单二进制 + 配置热重载（原子替换运行态）；策略引擎有序 first-match（DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/
  IP-CIDR/RULE-SET/GEOIP/FINAL）；规则集缓存优先秒起 + 后台刷新（内容真变才重载，防 OOM 死循环）；
  DoT 对代理域名合成网关 IP、直连域名返回真实 IP；SNI 嗅探还原目标；SOCKS5 桥接协议栈（协议实现不进 Go 主二进制）；
  Bot 与管理层共用同一套业务入口；健康监控、流量聚合统计、有界诊断日志、自更新带回滚；声明式配置。
- 具体机制上互相印证的：`policy.MatchDomainShortCircuit`（纯域名短路判定，DoT 免上游查询）与我们的 `internal/dns.Pipeline.Decide`；
  `ruleset.Fetcher`（SHA 比对 + `changed` 才重载）与我们的 `internal/ruleset.CacheContent`（sha256 内容寻址）；
  应用清单（GEOSITE 语义）与我们的 `internal/apps`。

### 5.2 5GPN-X 独有的（5gpn-next 没有，我们保留）

- **Telegram Bot 完整菜单**：纯 stdlib 长轮询（`internal/bot`，`TelegramClient` + `Handler` + `Ops`），
  主菜单 5 项（📊 状态、🌐 出口管理、📑 分流管理、🛠️ 5GPN 管理、📱 iOS 二维码），下挂出口切换/添加（含批量添加与订阅解析）/
  重命名/删除/健康检查、分流规则增删改、规则集管理、策略映射、DoT 域名与 DNS 上游设置、证书续期、服务重启、日志、iOS 二维码；
  文本命令 `/id`、`/start`、`/menu`、`/status`、`/exits`、`/rules`；全部操作映射为固定 argv，永不把用户输入拼进 shell。
- **wa-shim**（`internal/whatsapp`）：TCP/443 监听，按 Noise 前缀（`ED`/`WA`，握手头 `45440001`/`57410603`）
  把 WhatsApp 流量发往 `g.whatsapp.net`（手写 DNS A 查询解析，60 秒缓存），其余 fail-open 到 sniproxy 后端 `127.0.0.1:8443`；
  解决 WhatsApp 无 SNI 流量无法被 SNI 代理识别的问题。5gpn-next 对这类流量只有 hint 兜底，没有专用 shim。
- **quic-proxy**（`cmd/quic-proxy/main.go`）：UDP :443 的 QUIC SNI 透明代理，从 QUIC v1/draft-29 Initial 包 AES-GCM 解密提取 SNI，
  会话表按客户端地址，idle 300 秒清理，后端连接复用。
- **5gpn-ctl 的 26 个选项**：安装/升级、状态、规则更新、证书续期、DoT 域名与 DNS 上游设置、出口增删改查/切换/健康检查、
  规则与规则集增删改查/导入、分类→出口策略映射增删改查、域名覆盖（双引擎事务，同时写 mosdns override 与 mihomo/sing-box 规则）、
  Bot 与 WhatsApp 垫片安装、卸载；是用户日常运维的唯一命令行入口。
- **mosdns 分流管线**（`internal/dns.Pipeline`，照 `mosdns.yaml.template` 原样复刻）：GFWList/ChinaList/override 三集 +
  APNs（`push.apple.com` 永不合成网关 IP）+ Gmail 邮件域名直连；海外主备并发 2、国内 4 路 UDP 竞速→TCP 兜底（150ms）→
  海外兜底（800ms，含 `22.22.22.22`）；lazy 缓存 TTL 300 秒；AAAA/HTTPS/SVCB 一律拒绝；内外客户端区分；
  国内解析附加 ECS `139.226.48.1`；DoT `:853`。5gpn-next 的 DoT 是策略短路 + 上游竞速，没有这套 mosdns 语义的管线。
- **WireGuard 出口**：`ExitFromWireGuard` + `ParseWireGuardFile/Text` 解析 `/etc/wireguard/pgw-*.conf`；
  主机侧 nft egress 标记把代理流量送进 WG 隧道。5gpn-next 完全没有 WG 出口。
- **iOS 描述文件 :8111**：`internal/profile.Server`（路由 `/ios-dot.mobileconfig`、`/`、`/index.html`）+
  `IOSDoT(domain, publicIP)` 生成内容 + `internal/bot/qrcode.go` 生成二维码；由 `5gpn-ios-profile.socket`（:8111）socket 激活。
  5gpn-next 的描述文件走 HTTPS 网关端口（`:20443`）的随机路径下载，没有独立的 :8111 服务。
- **多出口协议 13 种 URI 解析**（`internal/node.Parse`）：ss（含两种编码）、vmess（含 Xray URL 与 Shadowrocket 形式）、
  trojan、vless（含 Reality `pbk`/`sid`/`fp`，`fp` 缺省 `chrome`）、hysteria2/hy2（保留 `mport` 端口跳跃）、tuic、anytls、
  socks5h/socks5/socks、http/https，另加 WireGuard 与 direct；spike §2 的 sing-box 映射已逐项验证。
- **规则导入**（`internal/ruleset.Convert`）：把外部规则列表转成网关规则，保留原始策略组作分类、由 policy-map 再解析到真实出口；
  丢弃服务端无意义的匹配器（PROCESS-NAME/SRC-IP/DEST-PORT 等）；`PGW_KEEP_CATEGORIES`/`PGW_DIRECT_CATEGORIES` 可覆盖。
- **策略映射 policy-map**（`/etc/5gpn/policy-map.conf`，`<分类>=<出口|direct|block>`）与“smart”出口概念、12 个 systemd 服务、
  锁定版本（mihomo 1.19.28、mosdns 5.3.4、sniproxy commit `f8d9a433`）、安装环境变量（`DOMAIN`/`REMOTE_DNS`/`LOCAL_DNS`/
  `FIREWALL_MODE`/`PGW_TUNING` 等）——全部是我们自己的对外接口，保持不变。

### 5.3 5gpn-next 有而我们缺的（仅作参考，是否引入由我们定）

- **TCP 接管 ingress**（`sniff`，含 hint 兜底、并发上限、ACME 应答）与 **QUIC 接管**（`quicfwd` + `quicsni`）——
  见 §1.6 路径（ii），是否采用由 M13 定。
- **DoH 阻断**（`BuiltinDoHBlock`：`dns.google` / `dns.google.com`）——Google Play 服务会用 DoH 绕过系统 DNS，
  阻断后回落系统 DNS；这是链路修复，不是广告拦截，可单独借鉴。
- **Google 下载链路修复规则**（`BuiltinGoogleFix`：`dl.google.com`/`gvt1.com`/`ggpht.com` 等固定走 proxy，
  防国内 DNS 解析到 Google 中国节点 IP 后手机直连被墙节点）。
- **PreferIPv4 快速失败**：出口无 v6 时 IPv6 字面量目标 0ms 失败，促使 Happy Eyeballs 立即回落 IPv4
  （生产实测：经 mihomo 代拨的 IPv6 对 Meta 多 edge 只是部分可达，没有 v6 反而更快）。
- **首字节看门狗 + 坏目标缓存 + SOCKS5 IPv6 端到端探测 + 自连接防护**（见 §2.4）。
- **规则集 Fetcher 的 `StaleError` 与 `Due()` 语义**（失败回退缓存但记为失败、失败后 1 小时重试、状态文件 `status.json` 供告警）。
- **自更新带事务回滚**（`internal/update`：新版启动失败自动回退旧二进制，升级结果消费式通知一次）与 **probe 逐层诊断**
  （`5gpnd probe` 输出策略→出口→连接→应用层结果）；**健康监控**（`internal/monitor`：出口探测 + 转发埋点 + DoT 上游耗时）；
  **证书续期 webroot 切换**（`internal/certrenew`：续期期间由网关自己在 :80 应答挑战，不再停服）；
  **nftables 防火墙管理**（`internal/fw`：独占表、幂等补规则、QUIC 放行周期复查）。
- **应用清单多 grok、disney 两个**（5gpn-next 共 14 个：google、youtube、chatgpt、claude、gemini、grok、netflix、disney、
  spotify、tiktok、x、meta、github、steam；我们 12 个，缺 grok/disney）——是否补由我们定，不影响架构。
- 我们**明确不要**的：广告拦截（§4.1）、Web 面板（§4.2）。

---

## 6. 对 M13 / M12 / M14 的参考意见（不是对齐方案）

### 6.1 M13 数据面：方案 A 维持，但嗅探缺口有两条解法路径

- **路径（i）维持计划 A（sing-box 子进程 + TUN）**：spike 的结论与前置条件不变——
  规则集切 SagerNet `.db` + export/compile（第三方 `.mrs` 用自研转换器兜底，`internal/ruleset/mrs.go`、`zstd.go` 已落地）；
  嗅探缺口按 spike 的（a）改 DNS 合成策略 /（b）FakeIP /（c）先做最小真机实验，三选一，M13 开工前定；
  TUN `address` 是否必填、REJECT 语义、`socks5h` 远端解析、Hysteria2 `obfs=gecko`、低内存实测等遗留项仍待解决。
- **路径（ii）借鉴 5gpn-next 的 ingress 模型**：Go 自己做 TCP :80/:443 接管 + QUIC 接管，
  sing-box 降格为 SOCKS5 协议桥（socks 入站 + 出站即可，不要 TUN 入站、不要 sniff 规则），DNS 合成网关 IP 原样保留，
  嗅探缺口消失；`.mrs`→`.srs` 转换不再需要（规则在 Go policy 引擎），但 spike §2 的协议映射仍然适用
  （sing-box 出站配置生成不变）。代价是入站行为与现有 mosdns/sniproxy/wa-shim 体系的等价性需逐项验证。
- **与 spike 结论的冲突点**：没有直接冲突——spike 验证的是“sing-box 作 TUN 数据面”，5gpn-next 证明的是
  “Go TCP 接管 + 协议栈作 SOCKS5 桥”，是两条不同的架构路线。唯一的冲突在工作范围上：
  若选路径（ii），M13 的工作从“生成 sing-box TUN 配置 + 规则集转换”变为“生成 sing-box SOCKS 入站 + 出站配置 +
  扩展 Go ingress 接管”，`internal/dataplane` 的职责随之改变；若选路径（i），则 5gpn-next 的 ingress 部分仅供参考，不引入。
- **无论哪条路径，以下直接采用**（§2.4、§5.3 的机制清单）：首字节看门狗、坏目标缓存、IPv6 端到端探测、
  自连接防护、出口登记前进端到端验证、端口分配策略、DoH 阻断、Google 下载链路修复、PreferIPv4 快速失败、
  `MatchDomainShortCircuit`、DNS 毒丸过滤、Fetcher“内容真变才重载”。

### 6.2 M12 安装器 + 5gpn-ctl：只参考，不照搬

- 可参考：5gpn-next `install.sh` 的做法（Release SHA256 校验、二进制与配置分离、已有配置默认保留、
  systemd 单元 + nft 服务、失败回滚）与“期望态配置 + reconcile”的思路；`panel-login` 这类一次性链接的思路我们不需要
  （没有面板）。
- 不照搬：我们的 26 个 ctl 选项、配置路径（`/opt/5gpn/etc/5gpn-go.json`、`/etc/5gpn/rules.conf`、`/etc/mosdns/` 等）、
  12 个 systemd 服务名、mosdns/sniproxy/wa-shim/quic-proxy 服务体系、安装环境变量名、锁定版本号，一律保持不变；
  mihomo 下载无 SHA 校验的做法明确不要学。

### 6.3 M14 验收：借鉴诊断思路

- 借鉴 `5gpnd probe` 的逐层诊断（策略→出口→连接→应用）做行为对照：对同一批域名/IP，
  对比 Go 重写版与旧版（Shell/Python + mihomo）的判定与拨号结果是否一致。
- sing-box spike 的遗留项（TUN `address`、REJECT 语义、`socks5h`、Hysteria2 `obfs=gecko`、低内存实测、
  sing-geosite 类别名映射）仍待 M13 解决后进 M14 验证；`cmd/quic-proxy TestConfiguredDNS` 的沙箱环境失败需在服务器上重跑。
- 分批删旧代码时，每批跑全量测试（`go test ./...` + `go vet` + `gofmt`）；`verify-go-migration.sh` 的 grep 禁令
  （不得引用 `tgbot.py`、`mihomo-*.py`、`5gpn-mihomo@`、`smart.yaml`）在路径（ii）下同样适用。
