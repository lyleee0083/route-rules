# route-rules

[![构建状态](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml/badge.svg?branch=sing-box)](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml)

为 sing-box TUN 提供一份脱敏运行配置，并把仓库自定义策略与经过审查的上游规则编译为可下载的 `.srs` 规则集。

## 功能

- 维护 TUN、DNS、路由规则集引用及脱敏出站示例。
- 通过 sing-box 原生 API 提供官方 Dashboard，支持运行时手动切换 Selector 节点。
- 导入广告拦截、GeoSite/GeoIP、Aethersailor 分类和中国 IPv4 CIDR 数据。
- 规范化、去重并按固定策略处理优先级；SRS 只存 matcher，动作由运行配置指定。
- 检查上游语义变化、运行配置、规则集顺序和工件引用。
- 通过 GitHub Actions 定时同步上游并生成可下载工件。

## 规则优先级

先接管指定的 DNS 流量，再拒绝 IPv6 目标 `::/0` 并执行嗅探。普通连接按以下顺序匹配，命中即停止。

1. **自定义规则按动作优先**。拒绝 > 直连（含目标端口 123）> 代理。每个动作只用一条路由规则，域名、IP 或端口任一命中即可。
2. **上游规则按类型优先**。域名 > IP > 端口，每类内部均为拒绝 > 直连 > 代理。
3. **未命中时走代理**。`route.final` 为 `PROXY`。

例如，识别到 `github.com:22` 时，上游代理域名优先于上游直连 IP 和端口。只有前面的规则都未命中，才会用 `upstream-direct-port` 中的 `Custom_Port_Direct` 对非标端口做直连兜底。需要代理的冷门服务可在 [自定义规则](custom/rules.json) 中按域名或 IP 指定。

DNS 先对 `AAAA` 查询返回空 `NOERROR`，其余查询只匹配与路由共享的纯域名 SRS，先自定义、后上游，各自按拒绝 > 直连 > 代理处理。IP 和端口规则只影响连接。详见[自定义路由规则](docs/custom_rules.md)和[运行配置说明](docs/runtime_configuration.md)。

## 上游来源

| 来源 | 用途 |
| --- | --- |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box SRS reject 规则 |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 按固定映射导入 GeoSite/GeoIP DAT 分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 固定映射的域名、IP、端口和服务分类 |
| [Clang 列表 1](https://ispip.clang.cn/all_cn.txt)、[Clang 列表 2](https://ispip.clang.cn/all_cn_apnic.txt) | 中国 IPv4 直连 CIDR |

本项目使用 Clang 列表生成并公开分发非商业用途的 IPv4 路由规则。上游链接、转换方式、许可和再分发限制见[上游来源说明](upstream_notice.md)。

Geo 审查以同一版本的 Loyalsoldier `geosite.dat` 和 `geoip.dat` 为准。先按[固定映射](upstream/aether_sailor_policy_map.json)划分分类边界，例如从 Microsoft 分类中排除 GitHub 和 Bing，再按上述优先级分流。构建会重新解析两个 DAT，核对全部记录、分类指纹、实际覆盖关系和合并输入。分类边界或覆盖关系发生变化时，查看同步审查或构建 Geo 审查工件中的报告和[审查说明](upstream/README.md)。

## 构建与下载

工作流在面向 `sing-box` 的 PR、推送到 `sing-box` 分支、手动触发以及每天北京时间 00:00（UTC 16:00）运行。PR 使用候选提交中已提交的规则记录执行完整只读构建与配置校验，不同步或提交上游更新。同步任务保留原始快照并生成可读记录，先通过 Geo 和索引审查，再由独立任务提交。分支构建任务校验记录清单后从已提交的记录构建。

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

同步时按发布时间选择 sing-box 最新官方 Beta，并使用 Mihomo 官方 `Prerelease-Alpha` 下的当前构建。两者均在解压前按对应发布元数据校验 SHA-256，校验失败会停止构建。最终编译固定使用本次同步记录的 sing-box Beta。具体版本与摘要记入 `upstream/records/manifest.json`。

1. 在 [构建工作流](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml) 中选择 `sing-box` 分支的成功构建，确认校验、同步、提交和构建任务全部通过。
2. 下载 `route_rules_<构建提交>_build_<运行 ID>_<尝试次数>`，核对工件名中的提交与 `build` 任务实际检出的提交。同步可能产生新提交。名称带 `review` 的工件是审查报告。运行工件保留 30 天。
3. 将下载的 ZIP 文件的 SHA-256 与该次运行记录的工件摘要比对。解压后检查 `config/` 中的 `sing_box_runtime.template.json` 和它引用的每个 SRS 文件，以及 `notices/` 中的署名和许可文件。

规则文件按 `来源_动作_类型` 命名。请保留目录结构并使用同一次构建的配置和规则集。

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

使用前请在本地副本中替换示例节点，保留规则集的相对路径。个人订阅、真实节点及认证信息只应放在本地副本中。若在仓库中测试，可用已忽略的 `config/sing_box_runtime_local.json` 保存个人配置，切勿直接修改公开模板来保存节点信息。

运行模板使用 `native` TUN DNS，只把发往 `172.19.0.2:53` 的查询交给 sing-box DNS 模块，不会重定向其他 DNS 地址。`AAAA` 查询直接返回空 `NOERROR`。其余查询中，reject 域名返回 `REFUSED`，direct 域名使用 AliDNS DoH，proxy 和未分类域名使用经 `PROXY` 的 Cloudflare DoH。

- [项目架构](docs/architecture.md)
- [运行配置说明](docs/runtime_configuration.md)
- [自定义规则格式与优先级](docs/custom_rules.md)
- [项目交接记录](docs/project_handoff.md)
- [上游来源与许可](upstream_notice.md)

## 许可

本仓库自编代码、配置、文档和 `custom/rules.json` 中由本项目编写的规则按 GPL-2.0 许可，详见 [`LICENSE`](LICENSE)。`upstream/data/`、`upstream/records/` 中的上游快照和派生记录，以及其他第三方材料不因此改变其原有许可；`licenses/` 保存上游项目的许可副本。本项目引用 Clang 数据，生成并公开分发非商业用途的 IPv4 路由规则。Clang 的准确性警告及许可说明见[来源说明](upstream_notice.md#china-ipv4-direct-sources)。非商业用途声明不代表已取得改编或再分发授权。使用、修改或再分发第三方规则数据前，请核对适用条款。
