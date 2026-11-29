# 数据面 Spike：sing-box A 方案验证（M0）

- 日期：2026-11-28
- 对象：sing-box **1.14.5**（2026-11-27 发布，当前最新稳定版）
- 结论先行：**A 方案（sing-box 子进程）成立**，但 spike 发现了**两个**硬缺口（不是计划里写的一个）：
  1. `.mrs` → `.srs` 无内置转换路径——但已验证两条替代路径，见 §1。
  2. **新发现**：嗅探到的域名只用于规则匹配，**不会改写拨号目标地址**；我们现有“DNS 合成网关 IP + mihomo `override-destination`”的设计在 sing-box 1.14.5 的非废弃接口里没有等价物，M13 开工前必须先做真机流量验证并定 DNS 方案，见 §4。
- 本文件只写调查结论，不改任何产品代码；`go.mod` / `go.sum` 未动。

## 方法与证据

- 下载 sing-box 1.14.5 官方 tarball 到 `/tmp`（未安装到系统），`version` / `rule-set` / `generate` / `check` 等静态命令实测；**没有 `run` 任何代理/隧道**。
- 下载 Go 模块源码 `github.com/sagernet/sing-box@v1.14.5`（`go mod download`，只读），核对 `option/` 全部出站/TUN/规则集结构体、`common/srs/binary.go`、路由与嗅探实现。
- 下载 MetaCubeX `meta-rules-dat` 的 `.mrs` 样本（`geosite/telegram.mrs`、`geoip/private.mrs`），zstd 解压后按 mihomo 源码（`rules/provider/mrs_reader.go`、`component/trie/domain_set*.go`、`component/cidr/ipcidr_set_bin.go`，Meta 分支，只读）手写了一个纯标准库 Go 解码器（在 `/tmp` 内，不在仓库里），**实测解出域名与 IP 段**，再走 `sing-box rule-set compile` 编成 `.srs` 并用 `rule-set match` 验证命中。
- 下载 SagerNet `sing-geosite` / `sing-geoip` 的 `.db`，实测 `geosite export` / `geoip export` + `compile` 全链路。
- 注意：调查中途一次解码器 bug（遍历循环漏了 `bmIdx++`）导致无限递归，触发 OOM，`/tmp`（512M tmpfs）被清空；之后全部关键证据重新下载、重新验证，本文件只写**重新验证后**的结果。

---

## 1. `.mrs` → sing-box rule-set（A 方案原定的唯一硬缺口）

### 1.1 先纠正计划里的一个前提：`.mrs` 不是 protobuf，`.srs` 也不是

| 格式 | 实际结构（均已实测/读源码确认） |
|---|---|
| `.mrs`（mihomo） | 外层 **zstd 帧**（magic `28 b5 2f fd`）；解压后：magic `"MRS\x01"`（4 字节）+ behavior（1 字节：`0`=domain，`1`=ipcidr）+ int64 BE count + int64 BE extra-len + extra + 体。domain 体是 mihomo 的 **succinct trie**（`component/trie/domain_set_bin.go`：version 字节 `1` + int64 BE 长度 + `leaves []uint64` + `labelBitmap []uint64` + `labels []byte`，键是反转后的域名）；ipcidr 体是（version `1` + int64 BE 条数 + 每条 16 字节 From + 16 字节 To，`component/cidr/ipcidr_set_bin.go`）。**没有任何 protobuf**。 |
| `.srs`（sing-box） | `common/srs/binary.go`：magic `"SRS"`（3 字节）+ 1 字节版本号 + **zlib** 压缩的 varbin 编码 `HeadlessRule` 序列。当前版本 `RuleSetVersionCurrent = 5`（`constant/rule.go`）；`rule-set compile` 会按规则实际用到的特性**向下兼容降级**，实测普通 domain/ip_cidr 规则编出的是版本 `2`（文件头 `53 52 53 02`）。也不是 protobuf。 |

所以“`.mrs`（protobuf）→ `.srs`（protobuf）写个 Go 转换器”的设想不成立——两边都是**自定义二进制**，转换器要做的是“解 zstd → 解 mihomo trie/区间集 → 生成 sing-box source JSON → 调 `rule-set compile`”，而不是 protobuf 转 protobuf。

### 1.2 sing-box 有没有 `.mrs` 转换路径？没有

实测 1.14.5 的 `rule-set` 子命令（`./sing-box rule-set --help`）：

```text
compile     Compile rule-set json to binary
convert     Convert adguard DNS filter to rule-set
decompile   Decompile rule-set binary to json
format      Format rule-set json
match       Check if an IP address or a domain matches the rule-set
merge       Merge rule-set source files
upgrade     Upgrade rule-set json
```

- `rule-set convert` 只有 `--type adguard`（AdGuard DNS filter → rule-set），**不认 `.mrs`**。
- `rule-set compile` 只接受 sing-box **source JSON**（`{"version": 2, "rules": [...]}`），不认 `.mrs`。
- `geosite` / `geoip` 子命令只认 sing-box 自己的 `.db`（v2ray `geosite.dat` / `geoip.dat` 格式），不认 `.mrs`。
- `rule-set` 的 `format` 只有 `source`（JSON）与 `binary`（`.srs`），按扩展名 `.json` / `.srs` 自动推断（`option/rule_set.go: ruleSetDefaultFormat`）。

### 1.3 推荐路径（按优先级）

**路径 1（推荐，主路径）：GEOSITE / GEOIP 改拉 SagerNet 官方源，sing-box 原生工具链完成转换——已端到端验证。**

- 源：`SagerNet/sing-geosite`（最新 release `20261127060932`，2026-11-27）与 `SagerNet/sing-geoip`（最新 `20261112`，2026-11-12），release 资产为 `geosite.db` / `geoip.db`（另有 `geosite-cn.db` / `geoip-cn.db`），**每个 `.db` 都配一个 `.db.sha256sum` 文件**，可直接做 SHA256 锁定。
- 链路（全部实测通过）：
  1. `sing-box geosite export telegram -f geosite.db -o geosite-telegram.json` → source JSON（`version: 2`，含 `domain` / `domain_suffix`）。
  2. `sing-box rule-set compile geosite-telegram.json -o geosite-telegram.srs` → 262 字节 `.srs`。
  3. `sing-box geoip export cn -f geoip.db` → **注意一个坑**：默认输出名是 `geoip-cn.srs`，但内容实际是 **source JSON**（`{"version": 2, ...}`），用 `-f binary` 去 `match` 会报 `invalid sing-box rule-set file`；必须再跑一次 `rule-set compile` 得到真正的 `.srs`（212K），或把 export 输出命名为 `.json`。实测编译后的 `geoip-cn.srs` 对 `223.5.5.5`（CN）命中、`1.1.1.1`（AU）不命中。
- 这条路覆盖我们 `mihomo-router-config.py` 里 `GEOSITE` / `GEOIP` 两类规则的全部用量（它们今天就是映射到 `meta-rules-dat` 的 geosite/geoip `.mrs` 直链）。类别名有差异需 M3 映射：`sing-geosite` 的 category 形如 `telegram`、`telegram@cn`（带 `@属性` 后缀），而 meta-rules-dat 用裸名；`geosite list` 可枚举。
- 代价：规则数据源从 MetaCubeX 换成 SagerNet；数据内容同源（都是 v2ray geo 数据编译），但类别划分与更新节奏以 SagerNet 为准，需 M13 验收时抽查几个常用类别（`cn`、`telegram`、`google` 等）的条目一致性。

**路径 2（兜底）：自研 `.mrs` → source JSON 转换器——已验证可行，工作量中等。**

- 实测：手写纯标准库 Go 解码器（zstd 解压用了 Python `zstandard` 仅作 spike 工具；生产实现需一个 zstd 库，见下）解出：
  - `geosite/telegram.mrs`：header `count=21`，解出 **42 条**（21 个 exact + 21 个 `.suffix`，即每个域名同时有精确与后缀两种形式；与 `DumpMrs` 把两者折叠为 `+.domain` 的语义一致）。域名集合与路径 1 导出的 `telegram` 类别逐项一致（`telegram.org`、`t.me`、`telegra.ph`、`tdesktop.com` 等 21 个基域名）。
  - `geoip/private.mrs`：`count=28`，解出 28 个 IP 区间（如 `10.0.0.0–10.255.255.255`、`fc00::–fdff:ffff:...`），每个区间用标准“区间→最小 CIDR 覆盖”算法即可转成 sing-box `ip_cidr`。
- 再把解出的结果拼成 source JSON（exact → `domain`，`.x` → `domain_suffix`，区间 → `ip_cidr`），`rule-set compile` 编成 `.srs`（346 字节），`rule-set match www.telegram.org -f binary` 命中、`example.com` 不命中。**全链路已闭环。**
- 工作量评估：约 200–300 行 Go。难点只有 domain trie 的遍历：要复现 `DomainSet.keys()` 的 LOUDS 式遍历 + rank/select（`openacid/low/bitmap` 的 `IndexSelect32R64` 语义是 0-based select，可用 `math/bits` 预计算 popcount 的朴素实现代替，无需引该库）。ipcidr 部分是平凡的（定长 32 字节/条）。外层 zstd 需引 `github.com/klauspost/compress`（BSD-3-Clause，与 MIT 兼容；mihomo 自己也在用它），或复用 sing-box 自带的 zstd 能力——A 方案下转换器是我们的独立小工具，建议直接引 `klauspost/compress`。
- 适用场景：用户通过 `--add-ruleset` 传入的**任意第三方 `.mrs` URL**（`RULE-SET` 规则），以及不愿换数据源时的 GEOSITE/GEOIP。建议 M13 实现为 `internal/ruleset` 的一个转换函数 + golden 测试（用本 spike 的 telegram/private 样本做对照）。

**路径 3（零开发）：规则集直接用 sing-box 原生形态。**

- 本地 classical 文本：我们 `parse_classical_rules` 已有解析逻辑，输出改为 sing-box source JSON（`DOMAIN`→`domain`、`DOMAIN-SUFFIX`→`domain_suffix`、`DOMAIN-KEYWORD`→`domain_keyword`、`IP-CIDR`→`ip_cidr`）再 `compile`，平凡。
- 远程规则集若上游本身提供 `.srs` / source JSON：`route.rule_set` 用 `{"type": "remote", "format": "binary"|"source", "url": ..., "update_interval": "24h"}` 直接引用（1.14 里 `download_detour` 已废弃，改用 `http_client`；见 §5）。
- 远程 text/yaml：今天 `mihomo-router-config.py` 也是按 text/yaml 拉取后由 mihomo 解析；sing-box 不吃 text/yaml 规则集，需我们先转 source JSON（同路径 3 前半句）。

**结论**：`.mrs` 硬缺口可解，**不构成否决 A 的理由**。主路径用 SagerNet `.db` + 原生 export/compile（零自研代码），`.mrs` 转换器只作为第三方 `.mrs` URL 的兜底。

### 1.4 规则在 sing-box 配置里的落点

- `route.rule_set`: `{"type": "local", "tag": ..., "format": "binary", "path": "...srs"}`（本地编译好的 `.srs`）；或 `{"type": "inline", ...}` 直接内嵌小规则。
- `route.rules`: `{"rule_set": "<tag>", "outbound": "<tag>"}`；`domain` / `domain_suffix` / `domain_keyword` / `ip_cidr` 也可直接写在 rule 里（inline headless rule）。
- 顺序：sing-box rules 按顺序首个匹配为准，与 mihomo 一致；`route.final` 对应 `MATCH,<final>`；REJECT 对应 `outbound: "block"`（见 §4 遗留项：与 rule action `reject` 的语义差异待 M13 golden 确认）。

---

## 2. 协议选项映射表（13 种 URI + WireGuard + direct）

对照基准：`internal/node.Parsed` 字段 + `lib/mihomo-exit-config.py` 的 mihomo 字段 → sing-box 1.14.5 `option/*OutboundOptions`（源码核对）+ `sing-box check` 实测（§2.3）。通用字段：`server` / `server_port`（`ServerOptions`）；`tls` 一律是 `OutboundTLSOptionsContainer` 下的 `tls: {enabled, server_name, insecure, alpn, utls, reality, ...}`。

| URI / 类型 | 我们已有的字段（Parsed） | sing-box 出站 `type` 与字段 | 特殊处理 |
|---|---|---|---|
| `ss://` | Cipher（method）、Password、`UDP=true` | `shadowsocks`：`method`、`password`、`network` | 方法枚举含全部 `2022-blake3-*`；**2022 方法的 password 必须是定长 base64 密钥**，`check` 会校验（用 `"pw"` 会报 `decode key: illegal base64 data`）；标准订阅里的 2022 密码本身就是 base64 密钥，直接透传即可。`network` 未指定时默认 TCP+UDP（与 mihomo `udp: true` 等价，M13 验收确认）。无 `udp` 布尔字段。 |
| `vmess://` | UUID、AlterID、Cipher（scy，缺省 `auto`）、TLS、ServerName、Network/Transport、WSPath/WSHost、GRPCServiceName、H2Path/H2Hosts | `vmess`：`uuid`、`alter_id`、`security`（枚举 `auto,none,zero,aes-128-gcm,chacha20-poly1305`；`auto` ✓）、`tls`、`transport` | `security` 即 mihomo `cipher`。transport 见 §2.1。`packet_encoding` 无 URI 对应，留空。 |
| `trojan://` | Password、TLS（恒 true）、ServerName、SkipCertVerify、Transport | `trojan`：`password`、`tls`、`transport` | `tls.server_name` = `sni`/`peer`/host；`tls.insecure` = `allowInsecure`。无额外字段。 |
| `vless://` | UUID、Flow、TLS、ServerName、SkipCertVerify、Reality、RealityPublicKey（pbk）、RealityShortID（sid）、Fingerprint（fp，缺省 `chrome`）、Transport | `vless`：`uuid`、`flow`、`tls`、`transport`；Reality → `tls.reality: {enabled, public_key, short_id}`；指纹 → `tls.utls: {enabled, fingerprint}` | **必做**：Reality 客户端在代码里硬性要求 uTLS（`common/tls/reality_client.go`：`uTLS is required by reality client`），只设 `reality` 不设 `utls` 会在初始化失败。`public_key` 用 base64 RawURLEncoding 解码且必须 32 字节（`check` 对非法值报 `invalid public_key`）；`short_id` 是 hex，≤8 字节。`fp` 缺省时 sing-box uTLS 默认 `HelloChrome_Auto`，但我们 Parsed 已默认 `chrome`，直接填 `fingerprint: "chrome"` 更确定。`flow: xtls-rprx-vision` 直接透传。 |
| `hysteria2://` / `hy2://` | Password、ServerName（sni）、SkipCertVerify、Obfs、ObfsPassword、PortHopping（mport，原脚本丢弃，Parsed 已保留） | `hysteria2`：`password`、`server_ports`、`hop_interval`、`obfs: {type, password}`、`tls` | **必做**：`mport` 的分隔符要翻译——sing-box 端口范围用冒号（文档示例 `"2080:3000"`），`check` 对 `"20000-30000"` 报 `bad port range`；`"20000-30000"` → `"20000:30000"`。`obfs`：我们 URI 只有 `obfs` 类型 + `obfs-password`，对应 `salamander`（`{type: "salamander", password}`）；`gecko` 需 `min/max_packet_size`，URI 里表达不了——如遇 `obfs=gecko` 需报错或忽略（M2/M13 定）。`up_mbps` / `down_mbps` / `hop_interval` 无 URI 对应，留空（mihomo 同样没有）。`tls.server_name`/`tls.insecure` 对应 `sni`/`insecure`。 |
| `tuic://` | UUID、Password、ServerName、SkipCertVerify、UDPRelayMode（缺省 `native`）、CongestionController（缺省 `bbr`） | `tuic`：`uuid`、`password`、`congestion_control`（枚举 `cubic,new_reno,bbr` ✓）、`udp_relay_mode`（枚举 `native,quic` ✓）、`tls` | 无特殊处理，两处枚举都直接命中。`zero_rtt_handshake` / `heartbeat` 无 URI 对应，留空。 |
| `anytls://` | Password、ServerName、SkipCertVerify | `anytls`：`password`、`tls` | 无特殊处理。`idle_session_*` / `min_idle_session` 无 URI 对应，留空。 |
| `socks5h://` / `socks5://` / `socks://` | Username、Password、RemoteDNS（仅 `socks5h` 或 `PGW_REMOTE_DNS`） | `socks`：`version: "5"`、`username`、`password` | **无直接对应**：sing-box 没有“经代理做远端 DNS 解析”的出站级开关（DNS 由 `route`/`dns` 规则决定）。TUN 场景下影响有限（域名解析本来就由我们的 Go DNS 做，TUN 里看到的是 IP）；但 `--check-exits` 的拨测语义与 `socks5h` 的本意（域名不要本地解析）需 M13 单独处理：拨测时对域名目标应走出站解析或先解析再拨 IP，并在文档里写明。`version` 固定 `"5"`。 |
| `http://` / `https://` | Username、Password、TLS（仅 https）、ServerName（=host） | `http`：`username`、`password`、`tls` | https → `tls: {enabled: true, server_name: <host>}`（mihomo 的 `tls_fields(proxy, host)` 等价）。`path`/`headers` 无 URI 对应，留空。 |
| WireGuard（`wg_to_proxy`） | Interface Address（v4/v6）、PrivateKey、Peer Endpoint/Port、PublicKey、PreSharedKey、AllowedIPs、MTU、PersistentKeepalive | **不是出站，是 `endpoints` 的 `wireguard`**（`WireGuardEndpointOptions`）：`address: [...]`、`private_key`、`peers: [{address, port, public_key, pre_shared_key, allowed_ips, persistent_keepalive_interval}]`、`mtu`、`system` | **结构变化**：1.14 里 WireGuard 只有 `RegisterEndpoint`，没有出站注册；出站 schema 明确排除 `wireguard` 类型。路由规则可以直接以 endpoint 的 `tag` 作为 `outbound`（`check` 已验证通过）。`system` 保持缺省 `false`（用户态 wireguard-go，与 mihomo 一致）。`mtu` 从 Interface `MTU=` 来；`ip` 需是 CIDR 形式（`wg_to_proxy` 的 `ip` 本来就是 `10.x.x.x/yy`）。 |
| direct | — | `direct` | 无字段。 |
| （全部） | — | `DialerOptions`（`detour`、`bind_interface` 等） | mihomo 没有对应物；缺省即可。`detour` 仅在远程规则集经指定出口下载时用（`http_client`，见 §5）。 |

### 2.1 传输（transport）映射（vmess / trojan / vless 共用）

| mihomo `network`（脚本 `transport_fields` 产物） | sing-box `transport` |
|---|---|
| （空）/ `tcp` | 省略 `transport` |
| `ws` | `{"type": "ws", "path": <WSPath, 缺省 "/">, "headers": {"Host": <WSHost>}}` |
| `grpc` | `{"type": "grpc", "service_name": <GRPCServiceName>}` |
| `h2` / `http` | `{"type": "http", "host": [<H2Hosts>], "path": <H2Path>}` |
| `quic` / `httpupgrade`（Parsed 只保留了原始 `Transport`，脚本与 Go 解析都不展开 host/path） | sing-box 支持 `{"type": "quic"}` 与 `{"type": "httpupgrade", "host", "path"}`，但现有解析层丢了对应参数；**与 mihomo 脚本行为对齐就是同样丢弃**，如需支持要在 M2 补解析（小缺口，非阻塞） |

### 2.2 `sing-box check` 实测（静态校验，未运行）

用一份覆盖全部出站的配置跑 `sing-box check -c`（TUN `pgw-smart` + 10 个代理出站 + direct/block + WG endpoint + 2 个本地 `.srs` rule-set + 首条 `sniff` 规则 + `final: direct`），**最终 `rc=0`**。过程中 `check` 抓出的三个真实映射错误（都已修正并复核）：

1. Reality `public_key` 不是任意 base64——必须是 32 字节 X25519 公钥（`invalid public_key`）；用 `sing-box generate reality-keypair` 生成的真密钥后通过。
2. Hysteria2 `server_ports` 范围分隔符是 `:` 不是 `-`（`bad port range: 20000-30000`）。
3. SS 2022 方法的 `password` 必须是定长 base64 密钥（`decode key: illegal base64 data`）；32 字节 base64 密钥通过。

另验证：路由规则引用 WG endpoint tag（`{"domain_suffix": [...], "outbound": "wg-out"}`）可通过 `check`；TUN 入站不写 `address` 也可通过 `check`（见 §3）。

---

## 3. TUN 入站

核对 `option.TunInboundOptions`（源码）与官方文档 `configuration/inbound/tun/`，对照今天 mihomo 的 TUN 参数（`device`、`stack`、`auto-route/auto-redirect: false`、`strict-route: false`、`mtu: 1400`）：

| 今天 mihomo 的项 | sing-box 1.14.5 对应 | 结论 |
|---|---|---|
| `device: pgw-smart` / `pgw-<name>`（11 字符规则，见 `interface_name()`） | `interface_name` | ✓ 直接对应。设备名生成逻辑（`pgw-` + 名或 sha256 前 11 位）由我们代码保持。 |
| `mtu: 1400`（`MIHOMO_MTU`） | `mtu: 1400`（uint32） | ✓ 直接对应。 |
| `stack: gvisor`（`MIHOMO_STACK`） | `stack`，枚举 `system,gvisor,mixed` | ✓ 直接对应。`mixed` = TCP 走 gVisor、UDP 走 system，可作后续调优选项。 |
| `auto-route: false` | `auto_route`，缺省 `false` | ✓ 直接对应。路由继续由项目自己的 nft/策略路由管理，与今天一致。 |
| `auto-redirect: false` | `auto_redirect`（仅在 `auto_route` 启用时可用，Linux nftables 自动重定向） | ✓ 保持 `false`（与 `auto_route: false` 联动，本来也用不上）。 |
| `strict-route: false` | `strict_route`（1.13.3 新增；文档：仅在 `auto_route` 启用时强制严格路由） | ✓ 保持 `false`；`auto_route: false` 时它无实际作用。 |
| （mihomo 无此项） | `endpoint_independent_nat` | **废弃字段**：`option/tun.go` 里仍有该字段但标 `schema: "omit"`，全源码检索**零处消费**；`check` 接受它但不生效。UDP NAT 行为改由 `udp_mapping` / `udp_filtering`（枚举 `endpoint_independent,address_dependent,address_and_port_dependent`，**缺省均为 `endpoint_independent`**）与 `udp_nat_max` 控制——缺省值即今天的行为，无需显式配置。 |
| （mihomo 无此项） | `address`（`[]` 缺省） | **待真机验证**：`check` 在不写 `address` 时通过，但 TUN 设备不配地址时，策略路由把包送进 TUN 后的收包/回包路径是否与今天一致，需 M13 在服务器上实测（可能需要配一个哑地址，如 `172.19.0.1/30` 风格，或确认无地址即可工作）。 |
| （mihomo 无此项） | `dns_mode`（`auto_route` 启用时缺省 `hijack`，否则 `disabled`） | ✓ 与我们一致：`auto_route: false` 时缺省 `disabled`，不做 DNS 劫持（DNS 由我们的 Go DoT 提供，不走 sing-box）。不要显式启用。 |
| `sniffer`（QUIC/TLS/HTTP 常开，见 §4） | 无等价全局开关 | 见 §4——这是第二个硬缺口。 |
| `udp_timeout` | `udp_timeout`（缺省 `5m`） | ✓ 可配，缺省即可。 |

**TUN 结论**：除 `endpoint_independent_nat`（死字段，改用 `udp_mapping` 缺省）与 `address`（需真机验证）外，全部与今天一致。

---

## 4. 新发现的第二个硬缺口：嗅探 ≠ 改写拨号目标

这是本次 spike 最重要的新发现，计划 §3.4 里没有。

**现状**：我们的 Go DNS（mosdns 语义）对非中国域名 A 记录**合成网关 IP**返回，客户端 TCP 连到网关 IP，nft/策略路由把包送进 mihomo TUN；mihomo 的 sniffer（`force-dns-mapping: true, override-destination: true`）从 TLS/QUIC/HTTP 里嗅出真实域名，**把拨号目标改写成该域名**，再按域名规则匹配、经代理出站拨号。没有这一步，代理出站拨的是网关 IP，流量就错了。

**sing-box 1.14.5 的情况**（源码核对，`route/route.go`、`route/rule/rule_action.go`、`common/sniff/`）：

- 嗅探是**路由规则动作**，不是入站全局开关：需在 `route.rules` 首条放 `{"action": "sniff"}`（可指定 `sniffer` 列表与 `timeout`，缺省 300ms、全部嗅探器开启：TLS ClientHello、HTTP Host、QUIC ClientHello、DNS、BitTorrent、SSH、RDP 等）。嗅探结果写入 `metadata.Domain` / `metadata.Protocol`。
- 域名规则（`domain` / `domain_suffix` / `rule_set`）匹配时**优先读 `metadata.Domain`**（`route/rule/rule_item_domain.go`），所以“按嗅探域名做路由”没问题。
- 但**拨号目标不改**：路由的 `preMatchFlow` 里 `result.Destination = metadata.Destination.AddrPort()`，即原始包目标地址；源码里把 `metadata.Destination` 改写为嗅探域名的分支只有 **FakeIP 反查**一条（`route.go` 约 580 行：FakeIP store 查到域名才把 Destination 置为 Fqdn）。嗅探本身不改 Destination。
- 旧的入站级 `sniff` / `sniff_override_destination` / `sniff_timeout` 字段在 `option.InboundOptions` 里仍存在，但标注 `Deprecated: Use rule action instead` 且 `schema: "omit"`；全源码检索，`SniffOverrideDestination` 在 `route/`、`protocol/tun/`、`adapter/` 里**零处消费**——1.14.5 里它已是死字段，不能指望。

**影响**：若保持“DNS 合成网关 IP”的设计不变、直接把 mihomo 换成 sing-box，嗅探到的域名只能用于选路，代理出站实际拨的仍是网关 IP，**代理流量会断**（直连 `direct` 出站同样受影响——它也会去连网关 IP 而不是真实 IP）。`sing-box check` 验不出这个问题，必须真机流量验证。

**候选解法（M13 开工前必须定其一，spike 不拍板）**：

- **（a）改 DNS 合成策略**：Go DNS 对需代理的域名返回**真实解析 IP**（经海外上游解析），TUN 包目标即真实 IP；嗅探只负责域名规则匹配，拨号走真实 IP——与标准 sing-box TUN 用法一致。需确认：客户端到网关的路由是否仍依赖网关 IP 合成（客户端在 `172.22.0.0/16` 内、经网关做透明代理，流量进网关靠的是默认路由/nft，不一定依赖合成 IP；但 mosdns 模板里合成网关 IP 的具体动机要 M4 复核，尤其是 `private_client` 与 `public_client` 的区分）。
- **（b）用 sing-box FakeIP**：DNS 改由 sing-box 内置 DNS 做 FakeIP 池，路由反查改写 Destination。但计划 §3.3 已定“不用 sing-box 内置 DNS，DoT 由原生 Go DNS 提供”，走这条要改计划，且 FakeIP 映射表需在 Go DNS 与 sing-box 之间共享（`experimental.cache_file` 或其他机制），复杂度高。
- **（c）M13 先做最小真机实验**：在服务器上跑 sing-box TUN + 首条 sniff 规则 + 一条域名规则，用真实 TLS 流量验证出站实际拨号目标；若实测证明某条未发现的路径确实会用 `metadata.Domain` 拨号，则缺口消失——但静态阅读的证据指向相反结论，不要赌。

---

## 5. 版本锁定（Q4）

- **锁定 1.14.5**（GitHub release `v1.14.5`，`published_at: 2026-11-27T00:38:38Z`，`prerelease: false`；与计划一致，是当前最新稳定版；1.15 仍为 alpha，未在 release 里出现稳定版）。
- 预编译包（release 资产清单核实，API 拉取）：
  - `sing-box-1.14.5-linux-amd64.tar.gz`（31,466,443 字节），SHA256 `ca57e405be6b7dc79a0efa91823a0cc4d81138cbe4a9aacbfd749c65e6fca3b2`（两次独立下载一致）。
  - `sing-box-1.14.5-linux-arm64.tar.gz`（28,867,170 字节），SHA256 `1bd0560b1afd4695fb29a28f86131f8426f6cd3ac5f6e844cafae0ab6f493023`。
  - 另有 `linux-amd64/arm64` 的 `-glibc` / `-musl` 变体、`.deb` / `.rpm` / `.apk` / OpenWrt `.ipk` 包。
  - 包内：`sing-box` 二进制 76M + `libcronet.so` 12M + `LICENSE`（GPL-3.0，见下）。
  - `version` 输出：`sing-box version 1.14.5`，`Environment: go1.27.4 linux/amd64`，`Tags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0,with_purego`，`CGO: disabled`。
- **校验文件获取方式——重要**：该 release **没有任何 checksum 资产**（API 列出的全部 100+ 个资产里无 `sha256sums.txt` / `.sha256` / `.sig`；直接取 `.../download/v1.14.5/sha256sums.txt` 返回 404）。安装器**无法**像现在对 mihomo/mosdns 那样下载官方校验文件比对；做法是把上面两个 SHA256 **直接钉死在安装器里**（与 mihomo 现有“SHA256 锁定”机制同款，只是哈希值由我们这次实测提供而非上游文件）。`.db` 文件则不同：`sing-geosite` / `sing-geoip` 的每个 `.db` 资产都配有 `.db.sha256sum`，可直接校验。
- 许可证：tarball 内 `LICENSE` 为 GPL-3.0（`Copyright (C) 2022 by nekohasekai`）。A 方案是**独立二进制**部署，与今天 mihomo（同样 GPL-3.0）的模型完全一致，我们的代码保持 MIT，**许可证无变化**。

---

## 6. A1（进程内嵌）的补充信息（Q5）

只做评估，未实际引入（`go.mod` 未动）。

- **入口**：模块根包 `box.go`，`box.New(box.Options{...})`；`Options` 内嵌 `option.Options`（即整份 JSON 配置的结构体形态）+ `Context`。Context 里的注册表由 `include.Context(ctx)` 注入（`include/registry.go`：`box.Context(ctx, InboundRegistry(), OutboundRegistry(), EndpointRegistry(), DNSTransportRegistry(), ServiceRegistry(), CertificateProviderRegistry())`）。生命周期由我们代码管理（`Box.Start()` / `Box.Close()`；每出口一个 `Box` 实例对应今天每出口一个进程的模型，但同进程内共享内存与端口，实例隔离、崩溃隔离、信号处理都要自己处理）。
- **构建标签**：官方默认标签在 `release/DEFAULT_BUILD_TAGS`：`with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_naive_outbound,with_usbip,with_openvpn,with_openconnect`（另有 `badlinkname,tfogo_checklinkname0` 内部标记）。我们功能所需的**最小集**是计划 §3.4 写的四个：`with_gvisor`（TUN gvisor 栈）、`with_quic`（Hysteria2/TUIC/QUIC 传输）、`with_wireguard`（WG endpoint）、`with_utls`（Reality 必需，见 §2）。缺任何一个对应功能会在运行时报 `... is not included in this build, rebuild with -tags ...`。其余标签（acme/clash_api/tailscale/cloudflared/naive/openvpn/openconnect/ccm/ocm/dhcp/usbip）按需裁剪以减小体积与依赖面。
- **依赖规模**：`go list -m all`（临时 `/tmp` 模块，只 require sing-box v1.14.5）= **193 个模块**；sing-box 自身 `go.mod` 有 **191 条 require（其中直接依赖约 77 条）**，包括 `github.com/sagernet/sing-*` 全家、`sing-tun`、`sing-vmess`、`sing-quic`、`sing-shadowsocks*`、`sing-anytls`、`wireguard-go`、`quic-go`（sing-box fork）、`gvisor`（sing-box fork）、`metacubex/utls`、`tailscale`、`caddyserver/certmagic`、`openai/openai-go`、`anthropic-sdk-go` 等。即使构建标签裁掉部分功能，`go.mod` / `go.sum` 仍要承载整个图谱；二进制体积与编译时间显著上升（官方 amd64 二进制 76M 供参考）。
- **许可证**：链接进我们的二进制即触发 GPL-3.0，项目许可证须 MIT → GPL-3.0（计划 §3.2 已述），这是 A1 的主要成本，非技术成本。

---

## 7. 最终推荐

| 方案 | 结论 |
|---|---|
| **A（sing-box 子进程）——推荐，维持原判** | 全部 13 种协议 + WireGuard + TUN + 规则集都有对应物，`sing-box check` 对完整配置通过；许可证不变；部署模型与今天一致。两个前置条件见下。 |
| A1（进程内嵌） | 技术上可行（`box.New` + `include.Context` + 四个最小标签），但许可证改 GPL-3.0 且拉入 193 个模块的依赖图谱；作为**后续可选优化**，不在 M13 首版做。 |
| B（自研数据面） | 不推荐（理由不变：Reality/VLESS/TUIC/AnyTLS 无宽松许可现成库，工作量与互通风险最高）。A 已验证成立后，B 无保留必要。 |

**A 方案开工前的两个前置条件（缺一不可）**：

1. **规则集**：GEOSITE/GEOIP 切到 SagerNet `.db` + `export`/`compile`（§1.3 路径 1）；第三方 `.mrs` URL 用自研转换器兜底（§1.3 路径 2，解码器已验证，约 200–300 行 Go + `klauspost/compress`）。
2. **嗅探/拨号目标**：在服务器上做一次真机流量实验，验证 sniff 后出站的实际拨号目标；并按 §4 的（a）/（b）/（c）定 DNS 方案。**这是 M13 最大的未知数**，不要在未验证的情况下按“嗅探会自动改写目标”来写配置生成代码。

---

## 8. 遗留未决问题（交 M13 / 总协调）

1. **§4 的 DNS 方案**：合成网关 IP 还是真实 IP 还是 FakeIP——需 M4（DNS 平面）与 M13 联合定；直接决定 TUN 流量的拨号目标是否正确。
2. **TUN `address` 是否必填**：`check` 通过不代表运行时可用；M13 真机验证无地址 TUN + 策略路由的收包/回包。
3. **REJECT 语义**：mihomo `REJECT`（TCP RST）对应 sing-box 的 `block` 出站还是 rule action `reject`（`method: default` 回 RST / `drop` 丢弃）——M13 golden 测试定。
4. **`socks5h` 的远端解析**：无出站级等价物；`--check-exits` 拨测与文档措辞需 M13 单独处理。
5. **远程规则集的更新机制**：`rule_set` remote 用 `update_interval`（缺省 `1d`）+ `http_client`（替代已废弃的 `download_detour`，后者在 1.14.5 仍可用但会报 deprecation 警告）；本地 `.srs` 自 1.10 起文件变化自动重载。更新失败的回滚语义（对标今天 `regen_smart`）由 M13 设计。
6. **健康检查**：`--check-exits` 的 UP/DOWN 没有 sing-box 内置等价物；可用 `urltest` 出站组或 Clash API 做探测，或由我们代码经实例的本地入站拨测——M13 设计。
7. **低内存档位**：sing-box 官方二进制 76M，≤1GB LOWMEM 档位的常驻内存需 M13 在服务器上实测（计划 §3.4.4 已列）。
8. **`sing-geosite` / `sing-geoip` 的类别名与更新节奏**：与 meta-rules-dat 的类别名有差异（`@属性` 后缀），M3 做映射表；`.db` 的 `.sha256sum` 可直接用于锁定。
9. **`quic` / `httpupgrade` 传输**：现有解析层丢参数，与 mihomo 脚本行为一致；如需支持，M2 补解析（小）。
10. **Hysteria2 `obfs=gecko`**：URI 表达不了 `min/max_packet_size`；M2/M13 定为报错还是忽略。

## 附：本次实测命令备忘（均在 `/tmp`，未改仓库）

```sh
# 版本与规则集命令
./sing-box version
./sing-box rule-set --help            # convert 仅 adguard；无 .mrs 路径
./sing-box rule-set compile in.json -o out.srs
./sing-box rule-set decompile out.srs
./sing-box rule-set match out.srs www.telegram.org -f binary
./sing-box geosite export telegram -f geosite.db -o geosite-telegram.json
./sing-box geoip export cn -f geoip.db -o geoip-cn.srs   # 注意：内容实为 JSON，须再 compile
./sing-box check -c check-config.json  # 完整配置，rc=0
./sing-box generate reality-keypair
# .mrs 解码（spike 工具，/tmp 内）
python3 -c "zstandard.ZstdDecompressor().decompress(open('x.mrs','rb').read())"
go run ./dec geosite-telegram.mrs.bin  # 42 条域名；geoip-private.mrs.bin 28 个区间
```
