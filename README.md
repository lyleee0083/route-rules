# route-rules

[![构建状态](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml/badge.svg?branch=sing-box)](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml)

为 sing-box TUN 提供一份脱敏运行配置，并把仓库自定义策略与经过审查的上游规则编译为可下载的 `.srs` 规则集。

> 分支导航：当前为 **`sing-box`** 分支（sing-box Beta，输出 `.srs`）；如需 Mihomo Alpha（输出 `.mrs` 与 `.yaml`），请切换至 [`mihomo` 分支](https://github.com/lyleee0083/route-rules/tree/mihomo)。

## 功能

- 通过 GitHub Actions 自动同步和审查上游数据，生成 sing-box 运行配置及配套规则集。
- 在[自定义规则](custom/rules.json)中指定拒绝、直连或代理，构建时自动校验、裁剪和去重。
- 通过 sing-box 原生 Dashboard 手动切换代理节点。

## 规则优先级

模板以 `dns_mode: native` 仅接管发往 `172.19.0.2:53` 的 UDP 和 TCP DNS 请求，按域名选择解析器或拦截请求。模板关闭 DNS 反向映射和流量嗅探。TUN 收到的 IP 连接按 IP 和端口分流，DNS 选用的解析器不决定连接出口。

IPv6 目标会被拒绝。普通 IPv4 连接先匹配自定义规则，再匹配上游规则。自定义规则按拒绝、直连、代理的顺序匹配，上游规则先匹配 IP，再匹配端口。非标准目标端口按[既定范围](upstream/aether_sailor_policy_map.json)直连，范围排除 53、80、443、3478 和 19302。未命中任何规则时走代理。目标端口 123 和源端口 41641 的直连条件见[匹配顺序和示例](docs/runtime_configuration.md#route-order-and-domain-association)。

上游广告例外只取消对应的拦截，之后仍按分流顺序匹配。例如，父域被拦截时，例外子域可以继续匹配直连或代理，同一父域下的其他子域仍受拦截。重要规则和导入范围见[转换说明](upstream/records/README.md#adblock-text-records)。

## 上游来源

| 来源 | 用途 |
| --- | --- |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | 从同一提交的两份文本导入适用于整个域名或单个 IPv4 地址的拦截与例外规则 |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 按固定映射导入 GeoSite/GeoIP DAT 分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 固定映射的域名、IP、端口和服务分类 |
| [Clang 列表 1](https://ispip.clang.cn/all_cn.txt)、[Clang 列表 2](https://ispip.clang.cn/all_cn_apnic.txt) | 中国 IPv4 直连 CIDR |

来源、转换方式和再分发限制见[上游来源说明](upstream_notice.md)。上游分类边界、覆盖关系或索引变化可能阻止构建，请结合审查工件和[审查说明](upstream/README.md#review)核对变化。

## 构建与下载

面向 `sing-box` 的 PR 使用提交中的记录执行只读构建。推送到该分支、在该分支手动触发或每天北京时间 00:00（UTC 16:00）运行时，工作流会先同步和审查上游数据，再从通过审查的提交构建。

### 本地检查

在仓库根目录使用 [go.mod](go.mod) 指定的 Go 1.27、Bash、Python 3 和 jq 运行以下命令。首次运行需要下载依赖。索引和 Geo 审查报告会写入 `work/`。正式的 Linux AMD64 构建由 GitHub Actions 执行。

```sh
jq -L tools/release_check -ne -f tools/release_check/release_test.jq
go test ./...
go vet ./...
go run ./cmd/snapshot_records -check
go run ./tools/index_check
go run ./tools/provider_check
go run ./tools/snapshot_privacy -root upstream/data
go run ./tools/snapshot_privacy -root upstream/records
go run ./tools/geo_data_check
```

联网校验可运行 `go run ./tools/source_check`，核对 GitHub 快照、DAT 文件和两项工具的发布摘要。PR 构建通过公开接口校验，可能受匿名请求频率限制。若 Mihomo 的滚动版本已更新，须等待新的快照同步通过审查。

### 正式构建与下载

构建使用[记录清单](upstream/records/manifest.json)中已校验的 sing-box Beta 和 Mihomo Alpha。每次同步时，规则源文件和 SRS 二进制文件都采用最新 Beta 的[当前规则格式](upstream/records/README.md#rule-format)。版本不一致会阻止发布。

1. 在 [构建工作流](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) 中选择 `sing-box` 分支的成功构建，确认校验、同步、提交和构建任务全部通过。
2. 下载 `route_rules_<构建提交>_build_<运行 ID>_<尝试次数>`，核对工件名中的提交与 `build` 任务实际检出的提交。同步可能产生新提交。名称带 `review` 的工件是审查报告。运行工件保留 30 天。
3. 将下载的 ZIP 文件的 SHA-256 与该次运行记录的工件摘要比对。解压后检查 `config/` 中的 `sing_box_runtime.template.json` 和它引用的每个 SRS 文件，以及 `notices/` 中的署名和许可文件。

请保留目录结构，使用同一次构建的配置和规则集。

## 仓库结构

| 路径 | 职责 |
| --- | --- |
| [AGENTS.md](AGENTS.md) | 项目约束、阅读顺序和任务指引入口 |
| [docs/rules/](docs/rules/) | 开发、审查、构建和交接等任务的操作规范 |
| `config/` | 运行配置模板、脱敏出站示例及构建工件路径 |
| `custom/` | 仓库维护的自定义规则输入 |
| `cmd/` | 上游导入、记录转换和规则合并命令 |
| `internal/` | Geo 数据解析、匹配和路径校验等共用逻辑 |
| `tools/` | 来源索引、数据和构建工件校验器 |
| `upstream/data/` | 保留的上游原始快照 |
| `upstream/records/` | 从快照生成的记录、构建输入和哈希清单 |
| `upstream/` | 上游固定策略映射和已接受基线 |
| `docs/` | 架构、运行配置和自定义规则说明 |
| `.github/workflows/` | 自动同步、检查和构建流程 |
| `LICENSE` | 项目自编材料的 GPL-2.0 许可文本 |
| `licenses/` | 随仓库保存的上游许可副本 |

## 配置说明

在本地副本中替换示例节点，保留规则集的相对路径。代理节点和直连目标的域名都只查询 IPv4 地址。仅有 AAAA 记录的域名无法连接。仓库内测试可用已忽略的 `config/sing_box_runtime_local.json`。请勿提交个人订阅、真实节点或认证信息。

- [运行配置、TUN、DNS 和 Dashboard](docs/runtime_configuration.md)
- [双分支一致性与已批准差异清单](docs/runtime_configuration.md#branch-parity-and-approved-differences)
- [自定义规则格式与校验](docs/custom_rules.md)
- [项目架构与发布检查](docs/architecture.md)
- [项目交接记录](docs/project_handoff.md)

## 许可

本仓库自编代码、配置、文档和 `custom/rules.json` 中由本项目编写的规则按 GPL-2.0 许可，详见 [`LICENSE`](LICENSE)。`upstream/data/`、`upstream/records/` 中的上游快照和派生记录，以及其他第三方材料不因此改变其原有许可；`licenses/` 保存上游项目的许可副本。本项目引用 Clang 数据，生成并公开分发非商业用途的 IPv4 路由规则。Clang 的准确性警告及许可说明见[来源说明](upstream_notice.md#china-ipv4-direct-sources)。非商业用途声明不代表已取得改编或再分发授权。使用、修改或再分发第三方规则数据前，请核对适用条款。
