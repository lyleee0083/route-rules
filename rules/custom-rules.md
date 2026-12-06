# 自定义分流规则

本文件记录个人自定义规则。唯一的全局 IPv6 规则必须放在最终 sing-box `route.rules` 列表第一条，优先级最高；DNS 劫持规则紧随其后，其他自定义规则再放后面。

规则输出按“匹配类型 + 动作”归并，匹配值规范化后去重。自定义规则整体优先于上游 reject；自定义内部冲突按 `reject` > `direct` > `proxy` 消解。完全被自定义规则覆盖的上游值从剩余 SRS 中移除。不同匹配类型仍各自成规则，避免改变语义。

## 全局 IPv6 规则

| 匹配条件 | 动作 | 说明 |
| --- | --- | --- |
| 目的 IPv6 `::/0` | `reject` | 单条最高优先级规则；当路由匹配时目标地址已是 IPv6，拒绝该连接，不受域名或端口规则影响。域名尚未解析为目标 IP 时是否命中，取决于完整配置的 DNS/路由流程 |

## Direct

| 类型 | 值 | 用途/备注 |
| --- | --- | --- |
| `domain` | `xiawenyun.com` | 自定义直连域名 |
| `domain` | `k-channel.yucomic.com` | 自定义直连域名 |
| `domain` | `hjqapi.aimeizhi.net` | 自定义直连域名 |
| `port` | `123` | 对应 `DST-PORT,123,DIRECT`；未额外限制 TCP/UDP |

## Proxy

| 类型 | 值 | 用途/备注 |
| --- | --- | --- |
| `domain` | `guzzoni.apple.com` | Apple 服务 |
| `domain` | `gspe1-ssl.ls.apple.com` | Apple 服务 |
| `domain` | `apple-relay.mask.apple-dns.net` | Apple Private Relay |
| `domain` | `apple-relay.fastly-edge.com` | Apple Private Relay |
| `domain` | `apple-relay.apple.com` | Apple Private Relay |
| `domain` | `apple-relay.cloudflare.com` | Apple Private Relay |
| `domain` | `apple-relay.akamaized.net` | Apple Private Relay |
| `domain` | `cp4.cloudflare.com` | Cloudflare |
| `domain` | `24bit.net` | 自定义代理域名 |
| `domain_suffix` | `smoot.apple.com` | Apple 服务；匹配主域及其子域 |

## 优先级与合并顺序

1. 全局 IPv6 `reject`（本文件唯一的全局 IPv6 规则）。
2. TCP/UDP 53 DNS 劫持。
3. 自定义 `reject` 规则。
4. 未被自定义 reject 覆盖的自定义 `direct` 规则。
5. 未被自定义 reject/direct 覆盖的自定义 `proxy` 规则。
6. 剔除完全被自定义规则覆盖项后的上游 `reject` SRS。
7. 无规则匹配时默认 `proxy`。

对应 sing-box 片段见 [`config/custom-rules.json`](../config/custom-rules.json)。合并到完整配置时，必须把全局 IPv6 规则留在最终 `route.rules` 的第一条，DNS 劫持规则紧随其后；自定义策略在上游 reject 规则集之前。

## DNS 分流

- 默认 DNS 使用 Cloudflare DoH，连接固定经 `PROXY` 出站；因此未列入直连策略的域名（包括默认代理域名和上游 reject 域名）不会把查询直接发往本地网络。
- 命中本文件 `Direct` 域名规则的 DNS 查询使用 AliDNS DoH，经 `DIRECT` 出站。
- 端口直连规则无法单独决定 DNS 解析器，因为 DNS 查询发生时还没有目标连接端口；此类查询使用默认 Cloudflare DoH。
- 生成片段包含 TCP/UDP 53 的 DNS 劫持规则。要防止系统 DNS 绕过 sing-box，完整配置必须让对应 inbound 接管这些请求；应用自带的 DoH/DoT 仍需由应用自身设置或其他策略处理。
