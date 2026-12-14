# route-rules

[![Build](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml/badge.svg?branch=sing-box)](https://github.com/lyleee0083/route-rules/actions/workflows/build.yml)

维护一份脱敏的 sing-box TUN 运行配置模板，并按固定策略合并自定义规则与多个上游规则源，生成 sing-box `.srs` 规则集。

## 功能

- 提供完整的 TUN 运行配置模板和三种脱敏出站示例。
- 合并自定义规则、广告拦截、GeoSite/GeoIP、Aethersailor 分类规则及中国 IPv4 地址段。
- 对规则规范化、优先级裁剪和去重；SRS 文件只包含匹配条件，路由动作由运行配置定义。
- 在发布前检查最终运行 JSON 与 SRS：规则优先级、IPv6 唯一规则、DNS 分流、SRS 唯一性和运行配置引用。
- 通过 GitHub Actions 定期检查上游并生成可下载的配置与规则集。
- 不收录个人订阅、真实节点或认证凭据。

## 规则优先级

运行配置和最终规则集按以下顺序处理：

1. 全局 IPv6 `::/0` reject
2. 自定义规则整体高于上游；自定义内部冲突按 reject > direct > proxy
3. 上游 reject
4. 上游 direct（包含延后处理的 GeoSite direct 父类）
5. 上游 proxy
6. 未命中时使用 `PROXY`

GeoSite 父子关系按固定 include/exclusion 映射计算有效 matcher：父类扣除已映射子类的贡献，子类未被更高优先级规则覆盖的 matcher 按其固定动作映射保留。GeoSite direct 父类与 proxy 子类的可计算交集写入命名中间 JSON 供审计；同一流量同时命中 direct 与 proxy 时由 direct 优先。运行模板在聚合动作组之前应用自定义 reject/direct/proxy 优先规则集，再按 reject > direct > proxy 顺序处理聚合 route 和 DNS 规则集。无法安全裁剪的自定义内部域名交集，以及 GeoSite 父子交集中无法安全判断的正则/关键字交集，会阻断生成。

除全局 `::/0` 外，不保留 IPv6 CIDR 规则。非标准端口直连范围排除端口 53、80、443、3478 和 19302。

## 上游来源

| 来源 | 用途 |
| --- | --- |
| [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) | sing-box SRS reject 规则 |
| [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat) | 按固定映射导入 GeoSite/GeoIP DAT 分类 |
| [Aethersailor/Custom_OpenClash_Rules](https://github.com/Aethersailor/Custom_OpenClash_Rules) | 固定映射的域名、IP、端口及服务分类 |
| [Clang IPNetDB](https://ispip.clang.cn/all_cn.txt)、[Clang APNIC](https://ispip.clang.cn/all_cn_apnic.txt) | 中国 IPv4 直连 CIDR |

GitHub 项目使用 GitHub raw 或 Releases 官方链接；其他上游使用发布方的官方源。Aethersailor 索引中的 CDN 地址只用于识别索引声明，实际规则数据从 GitHub raw 下载。完整链接、格式及许可见[上游来源说明](UPSTREAM-NOTICE.md)。

## 构建与下载

工作流在推送到 `sing-box` 分支、手动触发以及每天北京时间 00:00 运行（GitHub Actions 使用 UTC 16:00）。每次运行拉取并保存上游原始快照到 `upstream/data/`，再转换为按来源分类的可读数据记录并保存到 `upstream/records/`；原始快照或记录变化时由 Actions 机器人提交两者。构建 job 校验记录清单后只从已提交的数据记录生成规则。SRS 编译器版本与记录清单中的转换版本一致。

同步工作流会在执行 sing-box 和 Mihomo 前校验对应 GitHub Release 资产的 SHA-256，并将工具版本与摘要记录在 `upstream/records/manifest.json`；构建工作流再次校验所记录的 sing-box 编译器摘要。

从 [GitHub Actions](https://github.com/lyleee0083/route-rules/actions) 最近一次成功运行的 Artifacts 下载名称以 `route-rules-<commit>-build-` 开头的工件。工件包含运行配置模板、六个只含上游规则的 SRS（route-upstream-<动作>、dns-upstream-<动作>），以及最多六个只含自定义规则的优先规则集：route-custom-reject.srs、route-custom-direct.srs、route-custom-proxy.srs、dns-custom-reject.srs、dns-custom-direct.srs、dns-custom-proxy.srs。空规则集不输出；请保留 config/ 目录结构。构建工件保留 30 天。

Aethersailor 索引的类别、来源地址或目标组发生变化时，工作流生成审查报告并暂停发布。数据内容更新但索引语义未变化时，会按现有固定映射重新构建。空规则集不会生成 SRS，工件中的运行配置也会移除对应引用。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `config/sing-box.runtime.template.json` | TUN、DNS、路由动作和规则集引用模板 |
| `config/sing-box-outbound-examples.json` | AnyTLS、Shadowsocks、VLESS 脱敏出站示例 |
| `custom/rules.json` | 自定义规则输入 |
| `upstream/data/` | 定时同步并保留的上游原始数据快照 |
| `upstream/records/` | 可读的上游 matcher 记录、规范化索引、构建输入及哈希清单；build job 只从这里读取上游规则数据 |
| `upstream/` | 上游索引基线和固定动作映射 |
| `cmd/` | Go 上游解析、规则合并与优先级处理程序 |
| `docs/` | 自定义规则、运行模板及设置说明 |
| `.github/workflows/` | 自动检查、构建和工件发布流程 |

## 配置说明

运行模板使用 TUN 接管流量，并以 `native` 模式把系统接口 DNS 指向 TUN DNS 地址 `172.19.0.2`；只有发往该地址的 53 端口查询交给 sing-box DNS 模块，不重定向发往其他 DNS 地址的流量。reject 域名在 DNS 层直接返回 `REFUSED`，并由路由层继续拒绝匹配连接；DIRECT 域名使用 AliDNS DoH，PROXY/未分类域名使用 Cloudflare DoH。应用自带 DoH/DoT 仍按普通连接路由。实际使用前，请在本地副本中替换脱敏出站信息，不要把订阅链接、节点凭据、证书 pin 或个人配置提交到仓库。

`config/sing-box-outbound-examples.json` 中的 VLESS 示例保留了订阅里的 XHTTP 参数以供字段对照。官方 sing-box VLESS 传输列表不包含 XHTTP，因此该示例不能直接用于运行；其他出站示例也使用了脱敏凭据。

AnyTLS 订阅的 `insecure=1` 会映射为运行模板中的 `tls.insecure: true`，即跳过服务端证书校验。订阅字段 `hpkp` 是完整服务器证书 SHA-256 指纹，不作为证书 pin 写入 sing-box 配置。详见[运行配置说明](docs/sing-box-runtime.md)。

- [运行配置说明](docs/sing-box-runtime.md)
- [自定义规则格式](docs/custom-rules.md)
- [自定义设置与优先级](docs/custom-settings.md)
- [项目构建计划](docs/plan.md)
- [项目交接记录](docs/PROJECT_HANDOFF.md)
- [上游来源与许可](UPSTREAM-NOTICE.md)

## 许可

本仓库尚未为项目自编代码、配置和自定义规则指定许可证；`LICENSES/` 目录只保存上游项目的许可副本。使用、修改或再分发包含第三方规则数据的构建产物前，请阅读各上游项目的许可和[来源说明](UPSTREAM-NOTICE.md)。
