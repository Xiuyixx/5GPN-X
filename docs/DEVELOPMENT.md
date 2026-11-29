# 项目结构与本地检查

[返回首页](../README.md) · [安装、升级与排障](INSTALL.md)

## 目录职责

- `cmd/5gpn-ctl/`：Go 管理 CLI（26 个选项），无参数即安装，`--upgrade` 升级。
- `cmd/5gpn-go/`：Go 网关运行时入口与管理命令。
- `cmd/quic-proxy/`：QUIC 诊断工具。
- `internal/`：Go 包——安装器（`install`）、管理（`manage`）、DNS 分流（`dns`）、入站网关（`ingress`）、数据面 sing-box 桥（`dataplane`）、出口与节点（`egress`、`node`）、规则（`rules`、`ruleset`、`policy`、`runtime`）、Bot（`bot`）、证书（`cert`）、主机与服务（`host`、`service`）等。
- `docs/`：面向用户的安装、日常管理和配置参考；不要把实现细节堆回 README 主路径。
- `tests/`：Go 回归测试（`go test ./...`）。

旧 Shell/Python/PowerShell 代码（`install.sh`、`go-install.sh`、`lib/*.sh`、`lib/*.py`、`scripts/*.sh`、`tests/*.sh|*.py|*.ps1`）已随 M14 全部删除；模板与配置（`lib/mosdns.yaml.template`、`lib/sniproxy.conf`、`lib/rules-default.conf`）已分别内嵌为 `internal/dns` 的 embed 模板、`internal/ingress` 的 sniproxy 语义与 `internal/rules` 的 `DefaultRulesText`。

## 本地检查

完整检查与 CI 接近：

```bash
gofmt -l cmd internal
go vet ./...
go build ./...
go test ./...
```

APNs DNS 分流、规则与出口行为由 `internal/dns`、`internal/policy`、`internal/rules` 的 Go 测试覆盖；QUIC 由 `cmd/quic-proxy` 的 Go 测试覆盖（`TestConfiguredDNS` 需外部 DNS，在无外网的沙箱里会失败，属已知环境限制）。

测试应在隔离环境中运行；不要在真实服务器上执行安装、升级、卸载或依赖系统服务的测试。修改用户可见文档时，检查 README 中的链接。
