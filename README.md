# route-rules

[![Build](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml/badge.svg?branch=sing-box)](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml)

为 sing-box TUN 提供一份脱敏运行配置，并把仓库自定义策略与经过审查的上游规则编译为可下载的 `.srs` 规则集。

## 功能

- 维护 TUN、DNS、路由规则集引用及脱敏出站示例。
- 通过 sing-box 原生 API 提供官方 Dashboard，支持运行时手动切换 Selector 节点。
- 导入广告拦截、GeoSite/GeoIP、Aethersailor 分类和中国 IPv4 CIDR 数据。
- 规范化、去重并按固定策略处理优先级；SRS 只存 matcher，动作由运行配置指定。
- 检查上游语义变化、运行配置、规则集顺序和工件引用。
- 通过 GitHub Actions 定时同步上游并生成可下载工件。

## 规则优先级

先接管指定的 DNS 流量，再拒绝 IPv6 目标 `::/0` 并执行嗅探。DNS 查询先对 `AAAA` 记录直接返回空 `NOERROR`，其余 DNS 查询和普通连接各自按以下顺序匹配，命中即停止。空规则集自动省略。

**自定义拒绝 > 自定义直连 > 自定义代理 > 上游拒绝 > 上游直连 > 上游代理**

目标端口 123 属于自定义直连。除全局 IPv6 拒绝和自定义拒绝外，连接即使命中上游拒绝也直连。自定义代理优先于上游拒绝和上游直连。DNS 查询没有后续连接的端口信息，仍按域名规则独立处理。未命中的连接使用 `PROXY`。详细规则见[自定义路由规则](docs/custom-rules.md)和[运行配置说明](docs/runtime-configuration.md)。

## 上游来源

| 来源 | 用途 |
| --- | --- |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box SRS reject 规则 |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 按固定映射导入 GeoSite/GeoIP DAT 分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 固定映射的域名、IP、端口和服务分类 |
| [Clang IPNetDB](https://ispip.clang.cn/all_cn.txt)、[Clang APNIC](https://ispip.clang.cn/all_cn_apnic.txt) | 中国 IPv4 直连 CIDR |

上游链接、转换方式、许可和再分发限制见[上游来源说明](upstream-notice.md)。

Geo 审查以同一版本的 Loyalsoldier `geosite.dat` 和 `geoip.dat` 为准。先按[固定映射](upstream/aethersailor-policy-map.json)划分分类边界，例如从 Microsoft 分类中排除 GitHub 和 Bing，再按来源优先、来源内拒绝优先于直连和代理的顺序分流。构建会重新解析两个 DAT，核对全部记录、分类指纹、实际覆盖关系和合并输入。分类边界或覆盖关系发生变化时，查看 `geodata-review` 报告和[审查说明](upstream/README.md)。

## 构建与下载

工作流在面向 `sing-box` 的 PR、推送到 `sing-box` 分支、手动触发以及每天北京时间 00:00（UTC 16:00）运行。PR 使用候选提交中已提交的规则记录执行完整只读构建与配置校验；不会同步或提交上游更新。同步 job 保留原始快照并生成可读记录；分支构建 job 校验记录清单后从已提交的记录构建。sing-box 与 Mihomo 的 release 资产在执行前按对应发布元数据中的 SHA-256 校验，工具版本与摘要记入 `upstream/records/manifest.json`。

从 [GitHub Actions](https://github.com/lyleee0083/route-rules/actions) 中选择 `sing-box` 分支最近一次成功的发布构建，下载 `route-rules-<构建提交>-build-<运行 ID>-<尝试次数>`。名称带 `review` 的文件是审查报告。工件保留 30 天，包含渲染后的运行配置和非空 SRS 文件；下载后保留 `config/` 目录结构。空规则集不会生成文件，其运行配置引用也会被移除。

## 仓库结构

| 路径 | 职责 |
| --- | --- |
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
| `licenses/` | 随仓库保存的上游许可副本 |

## 配置说明

运行模板使用 `native` TUN DNS，只把发往 `172.19.0.2:53` 的查询交给 sing-box DNS 模块，不会重定向其他 DNS 地址。`AAAA` 查询直接返回空 `NOERROR`；其余查询中，reject 域名返回 `REFUSED`；direct 域名使用 AliDNS DoH；proxy 和未分类域名使用经 `PROXY` 的 Cloudflare DoH。个人订阅、真实节点及认证信息只应放在本地副本中。

- [项目架构](docs/architecture.md)
- [运行配置说明](docs/runtime-configuration.md)
- [自定义规则格式与优先级](docs/custom-rules.md)
- [项目交接记录](docs/project-handoff.md)
- [上游来源与许可](upstream-notice.md)

## 许可

本仓库尚未为项目自编代码、配置和自定义规则指定许可证；`licenses/` 只保存上游项目的许可副本。使用、修改或再分发包含第三方规则数据的构建产物前，请阅读各上游项目的许可和[来源说明](upstream-notice.md)。
