# 安装、升级与排障

本文是 5GPN-X 的安装操作指南。想快速开始时只需执行 README 中的命令；本页用于需要升级、自动化安装或排查失败的场景。

[返回首页](../README.md) · [日常管理与配置参考](MANAGEMENT.md)

## 1. 安装前检查

- 使用 Ubuntu 20.04+、Debian 11+、RHEL 8+ 或 Fedora 39+。
- 架构为 `amd64` 或 `arm64`，建议至少 512 MB 内存（推荐 1 GB 以上）。
- 以 root 运行，并准备公网 IPv4。
- 将一个域名的 A 记录指向服务器公网 IP；安装器会再次验证。
- 检查端口：公网 TCP 853（DoT）、TCP 80（证书验证），需要时开放 TCP 8111（iOS 描述文件）；客户端网段（透明代理）需要 TCP 80/443 和 UDP 443。默认 `FIREWALL_MODE=preserve`，安装器不会接管主机防火墙。

## 2. 首次安装

一键安装（推荐）：单条命令完成安装，不需要事先装 Go。脚本（仓库根目录的 `install.sh`）从 GitHub Release 下载预构建的 `5gpn-ctl` 做启动器并校验 SHA256，再把同版本的源码拉到 `/opt/5gpn-source`，随后由安装器自己装 Go 工具链、从源码构建 `5gpn-go` 并完成安装：

```bash
curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo bash
```

按提示输入安装信息：每个问题都是一块独立内容（步骤编号、说明、`>` 输入标记各占一行），每答一项都会确认一次，留空的可选项会明确显示“未填”，最后显示汇总、按回车开始安装：**网关域名**（必填，需已 A 记录指向本机；脚本先校验解析，解析到别的 IP 时会问是否继续）、**证书邮箱**（可留空，用于接收证书到期提醒；不填则用 `admin@域名`）、**Telegram Bot Token**（可留空，输入时可见、便于核对，逐条确认时显示“已填写（已隐藏）”，汇总里正常显示 Token 值）与**你的 Telegram 数字 ID**（只有填了 Bot Token 时才问，多个用英文逗号分隔；这是你的 Telegram 数字 ID，不是用户名，给 @userinfobot 发 `/id` 即可获取。填了 Token 但没填 ID 时会重新问，并明确问你是否确认跳过 Bot 配置）。落地节点不在提问里，只接受环境变量 `PGW_NODE`（填了会加为 `node1` 出口，默认出口仍为本机直出）。已有证书会复用，没有证书时才申请 Let's Encrypt 证书。

无交互环境请在 `sudo` 后预先提供至少 `DOMAIN`（可选 `EMAIL`、`PGW_NODE`、`TG_BOT_TOKEN`、`TG_ADMIN_IDS`；或设 `FGPN_NONINTERACTIVE=1` 跳过所有提问，旧前缀、为兼容保留）：

```bash
curl -fsSL https://raw.githubusercontent.com/Xiuyixx/5GPN-X/main/install.sh | sudo DOMAIN=dns.example.com EMAIL=admin@example.com bash
```

脚本固定安装 Release `v1.2.27`（见 `install.sh` 顶部的 `VERSION` 与 `COMMIT`，发新版时一起改）。已安装的服务器上重复执行会拒绝并提示用 `sudo /opt/5gpn/bin/5gpn-ctl --upgrade` 升级；首次安装失败后重跑即可重试。

手动安装（备选）：把仓库检出到源码目录（默认 `/opt/5gpn-source`），构建 Go 管理 CLI 后无参数运行即安装：

```bash
git clone https://github.com/Xiuyixx/5GPN-X.git /opt/5gpn-source
cd /opt/5gpn-source
go build -o 5gpn-ctl ./cmd/5gpn-ctl
sudo env PGW_COMMIT=$(git rev-parse HEAD) ./5gpn-ctl
```

安装器需要 `PGW_COMMIT`（40 位完整 SHA）来确定安装目标；不设时通过 git 解析 `main`（需联网）。

按提示输入域名；证书邮箱可通过 `EMAIL` 设置。直接在终端运行 `./5gpn-ctl` 时，未设 `DOMAIN` 会在终端提示输入（安装器从标准输入读取；管道输入 EOF 时直接报 DOMAIN 缺失，不会空转）。落地节点（`PGW_NODE`）、Bot Token（`TG_BOT_TOKEN`）与管理员 ID（`TG_ADMIN_IDS`）同样可通过环境变量提供。已有证书会复用，没有证书时才申请 Let's Encrypt 证书。

无交互环境请预先提供至少 `DOMAIN`（可选 `EMAIL`）：

```bash
sudo env DOMAIN=dns.example.com EMAIL=admin@example.com ./5gpn-ctl
```

安装日志写入 `/var/log/5gpn-install.log`。源码默认放在 `/opt/5gpn-source`，运行数据放在 `/opt/5gpn`，两者分开以避免升级覆盖配置。

环境变量必须写在 `sudo env ... ./5gpn-ctl` 中。一键安装脚本从 `/dev/tty` 提问（即使通过管道运行）；直接运行 `./5gpn-ctl` 时安装器从标准输入提问。自动化执行应确保没有交互终端，或预先提供所需设置。

### 固定到已审核提交（可选）

安装器需要 `PGW_COMMIT` 为 40 位完整 SHA 才能确定安装目标；不设时通过 git 解析 `main`（需联网）。一键安装脚本会把它设为所装 Release 对应的提交。如需固定到另一版本，可把 `PGW_COMMIT` 设为该提交的完整 SHA。自定义源码目录使用 `PGW_SRC_DIR`，必须是独立、非符号链接且父目录不可被普通用户写入的路径。

## 3. 升级

升级用 `sudo /opt/5gpn/bin/5gpn-ctl --upgrade`（或 Bot 里点“检查更新”），不要重跑一键安装命令（已安装的服务器上会被拒绝）。升级时：

- 保留域名、DNS、出口、规则、证书和 Bot 状态；不会重新运行首次安装向导。
- 先在 `/var/backups/5gpn/upgrade.*` 保存 root-only 备份和日志。
- 只重启升级前已经运行的服务，不会启用原先停用的可选服务。
- 升级失败会保留 `.install-attempt`、备份和日志；修复问题后重跑即可。
- 有未提交修改的 Git 源码会先备份；非 Git 源码目录不会被自动覆盖。

完整 Git checkout 中构建出的 `5gpn-ctl` 会把源码目录准备到 `PGW_COMMIT` 指定的提交再构建：干净检出时 fetch + 检出该提交；脏检出、非 Git 目录或缺失时用干净克隆替换（旧树归档保留，不删除）。手动维护源码时，先自行检出已审核提交，再运行 `sudo env PGW_COMMIT=<检出的完整 SHA> ./5gpn-ctl --upgrade`；这一方式不经过提交标记发布流程。一般用户仍建议用 `5gpn-ctl --upgrade` 或 Bot 的检查更新。

`--status`、`--update-rules` 等管理参数由 `5gpn-ctl` 本身处理，不会误触发安装或升级。

### 升级保护与限制

- “当前版本”按成功部署的完整提交 SHA 判断，不只比较 `VERSION`。成功后写入 `/opt/5gpn/.installed-commit`；解析分支或升级失败不会冒充成功。
- 升级会迁移托管模板并按现有设置重新生成配置，不重新申请证书，也不执行或重写 `tgbot.env`；自定义 `TG_STATE_FILE` 保持原位。
- 事务内失败会尝试恢复已快照的程序、托管配置及活动服务；恢复失败时保留快照位置。失败标记包括 `.install-attempt` 和 `.upgrade-attempt`，以终端提示为准。
- 离线升级使用已有规则缓存，不自动联网补齐。缓存缺失、为空或非法时拒绝发布并指出文件；ChinaList 允许 `cn`、`top`、`wang` 和 Punycode 顶级后缀。请先排查缓存，不要删除现有规则来绕过校验。
- 旧的非 Git `/opt/5gpn` 运行目录不必删除或改名。只有源码目录不算已安装；运行配置不完整时会拒绝升级，避免覆盖。源码检出或备份失败会保持旧源码不变。
- 不自动迁移古老的 dnsdist-only 部署或任意手工修改的 systemd 配置。旧 sing-box 出口的迁移限制见 [常见问题](MANAGEMENT.md#常见问题)。

## 4. 常用管理命令

日常管理命令（状态、规则、出口、DNS、Bot）见 [日常管理与配置参考](MANAGEMENT.md#命令参考)，`5gpn-ctl --help` 为准。不要直接编辑生成配置；优先使用 `5gpn-ctl` 或 Telegram Bot 管理。

## 5. 失败排查

### 安装或升级失败

先查看最后的错误和日志：

```bash
sudo tail -n 100 /var/log/5gpn-install.log
sudo find /var/backups/5gpn -maxdepth 2 -type f -name '*.log' -print
```

确认域名解析、公网 IPv4、磁盘空间和控制台访问正常，再重试。备份中可能包含私钥和 Token，请限制访问权限。

### 服务状态和日志

```bash
sudo systemctl --failed
sudo systemctl status 5gpn-go 5gpn-tgbot --no-pager -l
sudo journalctl -u 5gpn-go -u 5gpn-tgbot -n 100 --no-pager
```

服务名称可能因出口配置带有 `5gpn-mihomo@*` 实例；用 `systemctl list-units '5gpn-*'` 查看完整列表。

### 证书签发失败

确认 A 记录已指向本机，且公网可以访问 TCP 80。网关在 `:80` 直接应答 ACME http-01 挑战，续期不需要停服。

### DoT 测试

下面命令要求 `dig` 支持 `+tls`（较老版本可能不支持）：

```bash
dig +tls @dns.example.com -p 853 youtube.com
```

如果只有部分域名异常，先运行 `--update-rules`；如果所有查询失败，先检查 `5gpn-go` 状态、853 端口和域名证书。

## 6. 安全边界

安装会修改系统服务、路由和网络规则，建议在维护窗口操作并保留云厂商控制台。默认不清空主机防火墙；`FIREWALL_MODE=auto` 增量放行所需端口，`FIREWALL_MODE=managed` 才会接管 INPUT 防火墙，使用前请确认 SSH 端口。

Mihomo 首次安装锁定 `1.19.35`，校验官方 gzip 包的 SHA256；后续内核升级要求官方资产摘要。

安装意味着信任本仓库 GitHub `main`；固定 SHA 可以复现源码，但不是发布签名认证。首次安装涉及的系统包、网络规则和服务更改不支持跨阶段全量回滚；升级中的局部事务保护也不等于整台主机能原子恢复。

### iOS 通知延迟 / 打开应用才收到

`push.apple.com` 及其子域默认返回真实地址，避免 APNs 的 TCP/5223 连接被送到不支持该端口的网关；`push.apple.com` 与 `dns.google` 等内置例外不可被自定义规则或显式 `--proxy-domain` 覆盖。设备所在的蜂窝/专网需允许直达 Apple TCP/5223（443 回退），不应仅在本网关开放入站 5223 来代替。

升级后切换一次飞行模式，让 iOS 重建 DNS 和 APNs 连接，然后锁屏空闲 5–10 分钟，由另一设备发送消息验证。不要强制结束应用。若仍延迟，应检查实际 APNs DNS 响应、设备到 Apple 的路由及端口、iOS 通知权限/专注模式/定时摘要；只验证服务启动或 DNS 正常不能证明推送已恢复。

历史性能档的 30 秒 TCP conntrack 超时会迁移到 86400 秒；essential 档和自定义超时不变。可只读核对：`sysctl net.netfilter.nf_conntrack_tcp_timeout_established`。不要清空 conntrack 或重装描述文件来诊断。

### 首次迁移到 Mihomo

1.2.26 及更早版本的 Bot 只替换 Go 二进制，不能独自安装 Mihomo 与模板。不要直接点击更新。先备份节点源文件、规则、配置及旧二进制；通过维护窗口取得新版本校验通过的 `5gpn-ctl`，在临时目录执行 `sudo ./5gpn-ctl --prepare-mihomo`。该命令只安装或检查核心、预检节点、写入模板并执行 daemon-reload，不切换现有网关。若发现冲突模板或不兼容节点，先停止迁移并检查提示。不要直接覆盖自定义模板。

以下命令仅用于旧版 Go 部署，在可信终端核对下载来源后执行。它不会替换正在运行的网关：

```bash
(
  set -eu
  case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) exit 1;; esac
  work=$(mktemp -d); cd "$work"
  base=https://github.com/Xiuyixx/5GPN-X/releases/download/v1.2.27
  pkg="5gpn-x-1.2.27-linux-$arch.tar.gz"
  curl -fSL "$base/$pkg" -o "$pkg"
  curl -fSL "$base/5gpn-x-1.2.27-checksums.txt" -o sums
  awk -v p="$pkg" '$2==p {print $1 "  " p}' sums | sha256sum -c -
  tar -xzf "$pkg" 5gpn-ctl
  sudo ./5gpn-ctl --prepare-mihomo
)
```

准备成功后再用旧 Bot 升级。旧更新器仍可能检查旧核心；新版网关不再使用它。旧二进制及旧配置保留用于回退。若旧系统还有独立运行的 `5gpn-singbox@` 实例，先由管理员检查其开机状态和端口占用，不要混用两套服务。切换后逐一验证 `systemctl list-units '5gpn-mihomo@*.service'`、实际 TCP/UDP、默认出口和应用指定出口；仅主服务 active 不是验证通过。回退旧版前需停止并禁用本次新增的节点服务，再恢复备份。新版完整安装器也支持 `--upgrade`，必须使用新版入口而非旧版安装器。

每个已配置节点都有独立的服务、状态目录、回环 SOCKS 端口和资源预算。节点数量会影响总内存占用。删除节点会停用对应服务；默认出口切换不会停止其他节点。失效节点不自动回退 DIRECT。临时探测仅在私有目录运行，不能接管正式节点。
