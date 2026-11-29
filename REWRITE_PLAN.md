# 5GPN-X 全量 Go 重写方案（REWRITE PLAN）

> 依据：`REWRITE_INVENTORY.md`（417 行清单）。用户决定：整个项目用 Go 重写，
> 功能与对外接口保持不变；连 mihomo 数据面（TUN + 规则匹配 + 出口拨号）也用 Go 实现，不保留 mihomo。
> Web 面板和广告拦截不在重写范围（README 原文）。
> 本方案写好后由总协调汇报，数据面（M13）须等方案确认、库选型定案后再开工。
> 管理层模块（M1/M2/M4/M7/M8/M10/M11）无争议，先行开工。

---

## 0. 基线（2026-11-28 核实）

- 仓库：`Xiuyixx/5GPN-X`，main 分支，本地 `~/workspace/5gpn-x`，HEAD `97409cc`。
- Go 模块 `github.com/Xiuyixx/5GPN-X`，`go 1.23`；工具链 go1.26.0（`~/workspace/.tools/go/bin`）。
- 现有依赖仅 `github.com/miekg/dns v1.1.62`、`github.com/google/uuid v1.6.0`。
- 基线：`go build ./...`、`go vet ./...` 通过；`go test ./...` 全部通过，
  除 `lib/TestConfiguredDNS`（quic-proxy 测试，需真实 DNS 解析，在沙箱内超时——
  预先存在的环境相关失败，与重写无关；验收时在有网环境重跑）。
- 现有 Go 代码：`cmd/5gpn-go` + `internal/` 16 个包，约 4300 行。
- 待重写：Shell 约 7000 行、Python 约 6500 行、PowerShell 约 300 行。

---

## 1. 目标与硬性约束

1. **功能与对外接口一律不变**：`5gpn-ctl` 全部 26 个选项、配置文件格式与路径、
   systemd 服务名、端口（80/443 TCP+UDP/853/8111/8443 回环）、Telegram 命令与回调、
   iOS 端点 `:8111/ios-dot.mobileconfig`、安装环境变量名、锁定版本号。
2. **不改任何行为，只换实现语言**。每个重写模块都要有 Go 测试对照原版行为。
3. **不执行旧的 Shell/Python 脚本**（不运行 install.sh、tgbot.py、wa-shim.py 等）；
   不推送到 GitHub（推送与发版由总协调的上级负责）。
4. **删除 mihomo**：不再下载、不再运行、不再生成 mihomo 配置；`verify-go-migration.sh`
   的 grep 禁令随之扩展（不得引用 `tgbot.py`、`mihomo-*.py`、`5gpn-mihomo@`、`smart.yaml`）。
5. **不在范围**：Web 面板、广告拦截（仅保留现有分流语义里的 `block` 分类与
   mosdns `override-block.txt` 拒绝集，不扩展）。

---

## 2. 目标架构

### 2.1 现状（Shell + Python + mihomo/mosdns/sniproxy 外部二进制）

```text
客户端 DoT ──► mosdns(853) ──► 分流：国内直连 / 其他返回网关 IP
客户端 TCP/QUIC ──► 网关 IP ──► nft/策略路由 ──► mihomo TUN(pgw-smart/pgw-<name>)
                                              ├─► 规则匹配（rules.conf/policy-map/规则集）
                                              └─► 出口拨号（13 种协议 / WireGuard / 直出）
客户端 TCP 80 ──► sniproxy ──► 回环 8443 ──► 上游
客户端 TCP 443 无 SNI ──► wa-shim ──► WhatsApp / fail-open 到 sniproxy
客户端 UDP 443 ──► quic-proxy（Go）──► SNI 提取 ──► 上游
管理面：install.sh/5gpn-ctl + tgbot.py + 各 lib 模块
```

### 2.2 目标（全部 Go 代码 + 两个外部二进制）

```text
客户端 DoT ──► 5gpn-go dns（原生 Go DoT，见 §4）──► 同样分流语义
客户端 TCP/QUIC ──► 网关 IP ──► nft/策略路由 ──► 数据面（§3，sing-box 核心）
                                              ├─► 规则匹配（我们的 Go 代码生成路由表）
                                              └─► 出口拨号（sing-box 出站，13 种协议）
客户端 TCP 80 ──► 5gpn-go ingress（原生 Go SNI 代理，已有雏形）
客户端 TCP 443 无 SNI ──► 5gpn-go whatsapp（wa-shim 的 Go 重写）
客户端 UDP 443 ──► quic-proxy（已是 Go，移入统一构建）
管理面：5gpn-go（install/ctl/bot/run，全部 Go）
```

重写完成后，**唯一剩下的外部二进制是 sing-box（数据面核心）与 certbot（ACME）**，
其余全部是我们的 Go 代码；系统工具（nft、sysctl、systemctl、wg）仍由 Go 代码调用，
不重新实现。

---

## 3. 数据面设计（M13，等确认后开工）

### 3.1 数据面要做的事

- 创建并管理 TUN 设备（`pgw-smart` / `pgw-<name>`，MTU 默认 1400，gvisor 栈，
  `auto-route/auto-redirect: false`——路由仍由项目自己的 nft/策略路由管理，与今天一致）。
- 规则匹配：rules.conf（DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/IP-CIDR/IP-CIDR6/
  GEOSITE/GEOIP/RULE-SET/FINAL）+ policy-map（分类→出口）+ 应用覆盖（apps），
  按原有优先级决策（内置默认规则永远最先，FINAL 必须最后）。
- 出口拨号（13 种 URI 方案，见 `mihomo-exit-config.py`）：
  `ss`、`vmess`、`trojan`、`vless`（含 Reality `pbk`/`sid`/`fp`）、
  `hysteria2`/`hy2`、`tuic`、`anytls`、`socks5h`/`socks5`/`socks`、
  `http`/`https`，以及 WireGuard（`wg_to_proxy`，解析 `/etc/wireguard/pgw-*.conf`）、direct。
- 每个出口一个独立实例（与今天 `5gpn-mihomo@<name>.service` 一一对应），
  另加 `smart` 分流实例；出口切换 = 启停实例 + 更新 `/opt/5gpn/etc/current-exit`。
- 健康检查（`--check-exits` 的 UP/DOWN 语义保持）。

### 3.2 方案对比（选型待确认）

| 方案 | 做法 | 协议覆盖 | 许可证 | 工作量 | 风险 |
|---|---|---|---|---|---|
| **A（推荐）sing-box 子进程** | 我们的 Go 代码生成 sing-box JSON 配置，管理 sing-box 进程；锁定版本 + SHA256 下载，systemd 单元 `5gpn-singbox@.service` 替代 `5gpn-mihomo@.service` | 全部 13 种 + 更多（VLESS Reality/Vision、Hysteria2、TUIC、AnyTLS、WireGuard、SS 2022） | **MIT 保持**（独立二进制，与今天 mihomo 的部署模型完全一致） | 中（配置生成 + 生命周期 + 健康检查） | 低（成熟核心）；待解 .mrs→.srs（见 §3.4） |
| A1 sing-box 进程内嵌 | `box.Box` 进程内运行（`box.New` + 生成配置） | 同上 | **GPL-3.0**（链接进我们的二进制，需把项目许可证从 MIT 改为 GPL-3.0） | 中 | 中（进程内生命周期、内存、构建标签） |
| B 自研数据面（宽松许可库） | gVisor netstack（Apache-2.0）+ 各协议用宽松许可库/手写：Hysteria2 用 apernet/hysteria core（MIT）、WireGuard 用 wireguard-go（MIT）、SS 用 go-shadowsocks2（Apache-2.0，待核验）或手写 AEAD、Trojan/SOCKS/HTTP/direct 手写、VMess/VLESS/Reality/TUIC/AnyTLS 手写或找宽松许可库 | 全部，但 VMess/VLESS/Reality/TUIC/AnyTLS 无现成宽松许可库 | MIT 保持 | 大（数周，TUN+netstack 接线是最难的部分） | 高（协议互通风险、Reality/Vision 最难） |
| C 全手写 | 全部协议从零手写 | 全部 | MIT | 巨大（数月） | 极高（不推荐） |

**推荐 A**，理由：

- sing-box（`github.com/sagernet/sing-box`）是 Go 写的通用代理平台，协议实现委托给
  `sing-*` 库（`sing-vmess` 负责 VLESS+VMess、`sing-shadowsocks`/`sing-shadowsocks2`、
  `sing-quic` 负责 Hysteria2/TUIC、`sing-anytls`、`sagernet/wireguard-go`），
  出站类型覆盖我们需要的全部 13 种，TUN 入站支持 gvisor/system/mixed 栈，
  1.14.x 为当前稳定版（最新稳定 1.14.5，2026-11-27；1.15 仍为 alpha）。
- 部署模型与今天完全一致：锁定版本、SHA256 校验、systemd 每出口一实例；
  只是把 mihomo 二进制换成 sing-box 二进制，管理面代码的改动面最小。
- **许可证无变化**：sing-box 是独立二进制（GPL-3.0），如同今天的 mihomo（GPL-3.0），
  我们的代码保持 MIT；只有链接进二进制时才会触发 GPL-3.0（即 A1）。
- A1 作为后续可选优化（若接受许可证改为 GPL-3.0）；B 作为备选
  （若坚持“数据面代码全是自己写的”）。

**待确认（数据面开工前必须定）**：

1. 选 A、A1 还是 B（推荐 A）。
2. sing-box 版本锁定：建议 **1.14.5**（最新稳定），SHA256 随安装器锁定（与 mihomo/mosdns
   现有锁定机制一致）。
3. 若选 A1：是否接受项目许可证 MIT → GPL-3.0。

### 3.3 A 方案的落地形态

- 我们的 Go 代码（新包 `internal/dataplane`）负责：
  - **配置生成**：`config.Config`（egress/rules/rulesets/policy/apps）→ sing-box JSON
    （`inbounds: [tun]`、`outbounds: [...]`、`route: {rules, rule_set, final}`）。
    路由规则由我们的 `internal/rules` + `internal/ruleset` + `internal/policy`
    编译成中间模型（M3 的产出），再渲染为 sing-box 路由。
  - **生命周期**：下载/校验/安装 sing-box 二进制（复用今天 `install_mihomo_binary` 的
    SHA256 锁定流程）、生成 systemd 单元 `5gpn-singbox@.service`、
    启动/停止/重载、配置变更时原子发布 + 失败回滚（与今天 `regen_smart` 的回滚语义一致）。
  - **健康检查**：沿用 `--check-exits` 的 UP/DOWN 语义（对 sing-box 实例做连通性探测）。
- TUN：sing-box `tun` 入站，`interface_name: pgw-smart` / `pgw-<name>`、
  `mtu: 1400`、`stack: gvisor`、`auto_route: false`（与今天 mihomo 的 TUN 参数一致）。
- DNS：**不**用 sing-box 内置 DNS；DoT 仍由我们的原生 Go DNS（§4）提供，
  sing-box 只负责 TUN + 路由 + 出站拨号。

### 3.4 未决问题（M0 spike，在数据面开工前解决）

1. **`.mrs` → sing-box rule-set**：现有规则集是 mihomo `.mrs` 二进制格式
   （MetaCubeX meta-rules-dat 的 geosite/geoip 直链）与本地 classical 文本；
   sing-box rule-set 只认 `.srs` 二进制或 source（JSON/YAML）。
   Spike 要验证：sing-box 是否有 `.mrs` 转换路径（`rule-set convert/compile`），
   若无，则用 Go 写一个 `.mrs`→`.srs` 转换器（两者都是 protobuf，需核对 schema），
   或改拉 source 列表本地编译。**这是 A 方案唯一已知的硬缺口。**
2. **VLESS Reality 参数映射**：`pbk`/`sid`/`fp`/`flow` 等须逐一对照 sing-box 出站字段，
   用真实 URI 样本做 golden 测试。
3. **构建标签**：若走 A1，需 `with_gvisor with_quic with_wireguard with_utls`；
   A 方案不需要（sing-box 是预编译二进制）。
4. **低内存档位**：≤1GB 自动 LOWMEM 时 sing-box 的内存占用须实测（mihomo 同档位有调优参数）。

---

## 4. DNS 平面：原生 Go 替代 mosdns

mosdns（v5.3.4 外部二进制）的分流管线由我们的 Go 代码实现（`internal/dns` 扩展，
M4），语义照 `lib/mosdns.yaml.template` 原样复刻：

- 域名集：GFWList / ChinaList / override-direct / override-proxy / override-block /
  APNs（`push.apple.com` 永不合成网关 IP）/ Gmail 邮件域名（IMAP/SMTP/POP 直连）。
- 上游：海外主备（并发 2）、国内主（4 路 UDP 竞速）→ TCP 兜底（150ms 阈值）→
  海外兜底（800ms 阈值，含 `22.22.22.22`）；远程 fallback 阈值 1000ms。
- 缓存：`__CACHE_SIZE__`，lazy TTL 300s。
- 拒绝：AAAA（qtype 28）、HTTPS/SVCB（qtype 64/65）一律拒绝。
- 内外客户端区分：`172.22.0.0/16` 走 `private_client`（非中国域名 A 记录黑洞合成为
  网关 IP；GFWList 同样处理），其余走 `public_client`。
- ECS：国内解析附加 `139.226.48.1`。
- DoT 监听 `:853`（证书 `/etc/mosdns/certs/`，由 certbot + renew-hook 维护）。
- `internal/dns` 已有 DoT 服务与上游转发雏形（miekg/dns），M4 在此基础上补分流管线。

---

## 5. 入站平面：原生 Go 替代 sniproxy / wa-shim

- **sniproxy**（C 二进制，TCP 80 + 回环 8443，fallback 表 `.* *:80` / `.* *:443`）→
  `internal/ingress` 的 Go SNI 代理（HEAD 提交已引入 `ClientHelloSNI` 解析，M7 补齐
  fallback 语义与 HTTP 监听）。
- **wa-shim**（Python，TCP 443）→ `internal/whatsapp` 的 Go 重写（M7）：
  Noise 前缀分类（`ED`/`WA`、`45440001`/`57410603`）、手写 DNS A 查询解析
  `g.whatsapp.net`（60s 缓存，过滤自有 IP 与非全球 IP）、fail-open relay 到
  `127.0.0.1:8443`、环境变量名全部保持。
- **quic-proxy**（已是 Go，`lib/quic-proxy.go`）→ 移入统一构建（`cmd/` 或
  `internal/quic` 的进程监管改为直接复用其代码），不再单独 `go build` 单文件。

---

## 6. 包布局（目标）

```text
cmd/
  5gpn-go/        # Go runtime 入口：run / run-bot / run-dns / status / list-exits /
                  #   show-rules / set-exit / set-app / migrate / check / version / help（已有，扩展）
  5gpn-ctl/       # 新：安装器 + 管理 CLI（26 个选项，见 §7 M12；最终替代 install.sh）
internal/
  apps/           # 已有；补 netflix/spotify/x/steam，GEOSITE 语义与 Python 对齐（M6）
  bot/            # 大幅扩展：tgbot.py 全量（M6）
  cert/           # 新：cert.sh + renew-hook.sh（M8）
  config/         # 已有；随各模块扩展字段（保持 JSON 兼容）
  dataplane/      # 新：sing-box 配置生成 + 生命周期（M13，等确认）
  dns/            # 扩展：mosdns 分流管线（M4）
  egress/         # 扩展：direct + SOCKS5 → 13 种拨号器（M5 管理面；拨号器实现归 M13）
  host/           # 新：host-setup.sh（sysctl/nft/防火墙）（M9）
  ingress/        # 扩展：SNI 代理补齐 sniproxy 语义（M7）
  install/        # 新：install.sh 移植（bootstrap/阶段/事务升级/回滚）（M12）
  logx/           # 新：common.sh（日志/步骤/OS/内存/swap/IP/用户）（M1）
  manage/         # 扩展：全部管理操作（M3/M5/M6 按需补方法）
  migrate/        # 扩展：全量 legacy 迁移（M11）
  mihomo/         # 不建。mihomo 配置生成器（mihomo-*.py）不移植，由 dataplane 替代。
  node/           # 扩展：13 种 URI 方案解析（M2）
  policy/         # 扩展：接线 rules/ruleset 的完整决策链（M3）
  profile/        # 扩展：iOS HTTP 服务 + 二维码（M10）
  quic/           # 已有；quic-proxy 代码并入统一构建（M7）
  rules/          # 扩展：GEOSITE/GEOIP/RULE-SET/FINAL（M3）
  ruleset/        # 扩展：.mrs/ classical/远程拉取/内容寻址缓存（M3）
  runtime/        # 扩展：接线 rules/ruleset/policy 的完整 Dial 决策（M3/M13）
  service/        # 扩展：全部 systemd 单元管理（M9）
  whatsapp/       # 重写：wa-shim 逻辑（M7；现有进程监管保留）
scripts/          # build-go.sh 保留；install-go-runtime.sh / verify-go-migration.sh
                  #   随重写推进更新（grep 禁令扩展见 §1.4）
lib/              # 重写完成后：Shell/Python/PowerShell 文件全部删除，
                  #   仅保留模板（mosdns.yaml.template/sniproxy.conf/rules-default.conf
                  #   转为 Go embed 或 internal 包内嵌数据）与 quic-proxy.go（已并入）。
                  #   删除发生在 M14 验收通过后，分批删、每批跑全量测试。
tests/            # Shell/Python/PowerShell 回归测试随实现删除，改为 Go 测试；
                  #   行为对照用 Go golden 测试（见 §8）。
```

---

## 7. 模块拆分与里程碑

| 模块 | 内容 | 源文件 | 目标包 | 工作量 | 依赖 | 阶段 |
|---|---|---|---|---|---|---|
| M0 | Spike：.mrs→sing-box rule-set 转换验证 + sing-box 1.14.5 行为探查 | — | — | 小 | — | 数据面前置 |
| M1 | 基础库：日志/步骤/OS/内存/swap/IP/用户 | `lib/common.sh` | `internal/logx`（新） | 中 | — | P1（先行） |
| M2 | 节点 URI 解析：13 种方案 | `lib/mihomo-exit-config.py` 的解析部分 | `internal/node` | 大 | — | P1（先行） |
| M3 | 规则/规则集/策略 + 规则导入 | `lib/rules.sh`、`lib/rules-import.py`、`lib/mihomo-router-config.py` 的规则部分 | `internal/rules`、`internal/ruleset`、`internal/policy`、`internal/runtime` | 大 | M2 | P2 |
| M4 | DNS：原生 Go 分流管线 + 上游/域名管理 | `lib/dns.sh`、`lib/mosdns.yaml.template`、`lib/update-rules.sh` | `internal/dns`、`internal/ruleset` | 大 | M1 | P1（先行） |
| M5 | 出口管理：增删改查/切换/健康检查/WireGuard | `lib/exits.sh` | `internal/egress`、`internal/manage`、`internal/node` | 大 | M2 | P2 |
| M6 | Telegram Bot 全量 | `lib/tgbot.py`（2765 行） | `internal/bot`、`internal/apps`、`internal/manage` | 大 | M3、M5 | P3 |
| M7 | wa-shim + SNI 代理 + quic-proxy 并入 | `lib/wa-shim.py`、`lib/sniproxy.conf`、`lib/quic-proxy.go` | `internal/whatsapp`、`internal/ingress`、`internal/quic` | 中 | — | P1（先行） |
| M8 | 证书：申请/续期/hook | `lib/cert.sh`、`lib/renew-hook.sh` | `internal/cert`（新） | 中 | M1 | P1（先行） |
| M9 | 主机/服务：sysctl/nft/防火墙/服务安装编排 | `lib/host-setup.sh`、`lib/services.sh` | `internal/host`（新）、`internal/service` | 大 | M1、M4、M5 | P2 |
| M10 | iOS 描述文件 HTTP 服务 + 二维码 | `lib/ios-http.py`、`lib/profile` | `internal/profile` | 小 | — | P1（先行） |
| M11 | 迁移：全量 legacy 迁移 | `scripts/install-go-runtime.sh` 的迁移步骤 | `internal/migrate` | 中 | M3、M5 | P1（先行） |
| M12 | 安装器 + 5gpn-ctl CLI（26 选项） | `install.sh`、`go-install.sh`、`scripts/*` | `internal/install`（新）、`cmd/5gpn-ctl`（新） | 大 | 全部 | P3（最后） |
| M13 | 数据面：sing-box 配置生成 + 生命周期 | `lib/mihomo-exit-config.py`、`lib/mihomo-router-config.py` 的生成部分 | `internal/dataplane`（新） | 大 | M0、M2、M3、M5 | P4（等确认） |
| M14 | 验收：全量测试、行为对照、删旧代码、文档 | — | — | 中 | 全部 | P5 |

**里程碑**：

- **P1（先行，7 个模块并行）**：M1、M2、M4、M7、M8、M10、M11。
- **P2**：M3、M5、M9。
- **P3**：M6、M12。
- **P4**：M0 spike → 方案确认 → M13 数据面。
- **P5**：M14 验收，分批删除旧 Shell/Python/PowerShell，每批跑全量测试。

---

## 8. 测试策略（每个模块必做）

- **Go 单元测试**：每个重写模块都要有 `_test.go`，覆盖正常路径、边界、错误路径。
- **行为对照（golden 测试）**：把原版的可观测输出做成 golden 数据，
  新 Go 代码的输出必须与之逐字节/逐字段一致：
  - URI 解析 → `EgressConfig` 字段（M2，用 `mihomo-exit-config.py` 的样本 URI）。
  - 规则解析/分类折叠 → 规则行 + category（M3，用 `rules-import.py` 的样本）。
  - DNS 分流 → 给定域名/客户端 IP 的上游选择与合成 IP（M4，用 mosdns 模板的语义）。
  - Bot 菜单文案/回调 data → 与 tgbot.py 的字符串一致（M6）。
  - 配置生成 → 生成的 sing-box JSON 经 `sing-box check` 校验（M13）。
- **不运行旧脚本**：对照数据来自**阅读**旧代码得到的期望输出（手写 golden），
  不执行 install.sh/tgbot.py/wa-shim.py 等。
- **回归门**：每个模块完成后 `gofmt` + `go vet ./...` + `go test ./...` 全过
  （除已知的 `lib/TestConfiguredDNS` 环境相关失败）。

---

## 9. 依赖取舍

| 依赖 | 用途 | 许可证 | 状态 |
|---|---|---|---|
| `github.com/miekg/dns`（已有） | DNS 协议（DoT 服务端、上游转发） | BSD | 保留 |
| `github.com/google/uuid`（已有） | ID 生成 | BSD | 保留 |
| `github.com/sagernet/sing-box` v1.14.5 | 数据面核心（仅 A/A1 方案；A 为二进制依赖，不进 go.mod；A1 才进 go.mod） | GPL-3.0-or-later + 商标条款 | 待确认（M13） |
| `github.com/apernet/hysteria` core | 仅 B 方案：Hysteria2 客户端 | MIT | 备选 |
| `golang.zx2c4.com/wireguard` | 仅 B 方案：WireGuard 用户态 | MIT | 备选 |
| `gvisor.dev/gvisor` | 仅 B 方案：TUN netstack | Apache-2.0 | 备选 |
| `github.com/quic-go/quic-go` | 仅 B 方案：QUIC（Hysteria2/TUIC 传输） | MIT | 备选 |
| `github.com/skip2/go-qrcode` | Bot 的 iOS 二维码（M6/M10，若需） | MIT | 待核验后引入 |
| `github.com/go-acme/lego` | 可选：替代 certbot CLI 做 ACME（M8 后续优化，首版仍调用 certbot CLI，行为不变） | MIT | 暂不引入 |

**原则**：管理层只用标准库 + 已有依赖；新依赖须在方案里写明许可证并经确认；
`go.mod`/`go.sum` 由总协调统一管理，P1 模块不得擅自改动（需要新依赖时在回报里写明）。

---

## 10. 风险与未决问题

1. **库选型（§3.2）**：A / A1 / B 待确认；许可证影响最大（A 保持 MIT，A1 改 GPL-3.0）。
2. **.mrs→.srs（§3.4）**：A 方案的唯一硬缺口，M0 spike 验证。
3. **Reality/Vision 参数映射**：须逐字段 golden 测试（M13）。
4. **低内存档位**：sing-box 在 ≤1GB 机器上的内存须实测（M13 验收）。
5. **Bot 是用户日常操作面**：菜单文案、按钮布局、回调 data 必须逐字一致（M6 重点验收）。
6. **安装器是最后拼装**：M12 依赖全部模块，期间各模块的接口变动由总协调裁决。
7. **测试环境**：无真实服务器验收；上线前须在服务器做安装验收（README 原话：
   Go-first 安装完成服务器验收后才移除旧 install.sh）。

---

## 11. 路线 (ii) 决策记录（2026-11-28，用户已定；M13 按此执行，原 TUN 方案 A 与真机实验已废弃）

- **数据面路线**：Go 自己做 TCP/QUIC 接管 ingress，sing-box 只做 SOCKS5 协议桥（每出口一个子进程，SOCKS 入站 `127.0.0.1:<端口>` + 该出口出站/WG endpoint；无 TUN、无 sniff、无路由规则）。DNS 合成网关 IP 原样保留。依据：`DATAPLANE_SPIKE.md` §4（sing-box 嗅探不改写拨号目标）+ `NEXT_ALIGNMENT.md` §1（5gpn-next 因不用 TUN 而无此缺口）。
- **`:443` 端口归属（M13 决策）**：Gateway（`internal/ingress`）独占 `:443` 与 `:80`。旧 `internal/whatsapp` Shim 的 `:443` 监听退役——其 WhatsApp Noise 场景已由 Gateway 的 hint 兜底覆盖（测试：Noise 字节经 hint 拨 `g.whatsapp.net:443`），其 fail-open 到 sniproxy `127.0.0.1:8443` 已随 sniproxy 被 Gateway 拨号取代而失效。M12 接线时只启动 Gateway，不启动 whatsapp Shim；whatsapp 包本身留待 M14 随旧代码一并清理。
- **规则集**：sing-box 侧不再需要规则集（`.mrs`→`.srs` 转换已废弃，`internal/ruleset/singbox.go` 已删）；规则在 Go policy 引擎里，`.mrs` 解码器（`internal/ruleset/mrs.go` + `zstd.go`）保留，`testdata/telegram.mrs` 保留作 golden 测试样本。
- **sing-box 桥接配置**：`internal/dataplane/bridge`（SOCKS 入站 + 出站 + `route.final`），协议映射 `internal/dataplane/outbounds`（13 种，按 spike §2），进程管理 `internal/dataplane/process`（每出口一进程、端口 max+1、端到端 SOCKS5 探测、登记前验证）。
- **待接线（M12）**：sing-box SOCKS5 桥的生产注册（`manage.ExitEngine` 与 `manage.ExitStore.SetProber` 接线、`5gpn-singbox@.service` 单元）、`internal/cert` 调用 `ACMEChallenges.Set` 注册续期 token、Gateway 与 sing-box 桥的完整链路端到端验证、hint 接线（建一个共享 `hint.Store` 实例，同时交给 dns pipeline 的 `OnRewrite`、Gateway 与 QUIC server，三方共用同一实例，不要各建各的）、`internal/quic.Process` 监管接新 flags（idle/max-sessions 等，目前只传 `-l`/`-dns-file`）。
- **quic-proxy.service 退役（M12 决策，2026-11-28）**：`install.Runtime` 已在网关进程内跑 QUIC server（`internal/quic.Server`），与独立的 `quic-proxy.service` 抢 UDP :443。决定：安装器不再安装/enable `quic-proxy.service`；升级时若旧单元存在则 disable + stop（避免端口冲突）；卸载仍清理其 drop-in（已实现）。`cmd/quic-proxy` 二进制保留作独立诊断工具，不删除。
- **Bot 服务列表待重设计（M14）**：`internal/bot/model.go` 的 Services/RestartServices/StatusItems 仍是 tgbot.py 原样（mosdns、sniproxy、wa-shim、quic-proxy、5gpn-ios-profile、5gpn-tgbot），四者皆已退役、现都在 5gpn-go.service 内。M14 需把 Bot 的服务模型改到新架构（5gpn-go + 5gpn-singbox@<出口> 实例 + ios-profile + tgbot），含动态 sing-box 实例的枚举方式；改动时同步更新 model_test.go 的 golden 测试（原样对照 tgbot.py 的属性随之终止）。
- **ServiceSet 已同步**：`internal/service/services.go` 的 Services() 已去掉 quic-proxy.service（测试改到“不得出现”列表）；Replacements 表的 quic-proxy 条目已更新为退役说明。
