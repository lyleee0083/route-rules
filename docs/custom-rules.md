# 自定义分流规则

本文件记录个人自定义规则。唯一的全局 IPv6 规则必须放在最终 sing-box `route.rules` 列表第一条，优先级最高；随后是自定义策略和上游 reject 规则。本项目不对发往其他 DNS 地址的查询做全局重定向或劫持。

规则源先按“匹配类型 + 动作”归并并去重，最终生成六个按用途和动作聚合的 SRS，以及最多六个自定义 reject/direct/proxy 优先 SRS。运行模板先应用自定义优先集，再按聚合动作组的 reject > direct > proxy 顺序处理。自定义内部冲突按 reject > direct > proxy 消解；不同匹配类型仍各自成规则，避免改变语义。

## 全局 IPv6 规则

| 匹配条件 | 动作 | 说明 |
| --- | --- | --- |
| 目的 IPv6 `::/0` | `reject` | 单条最高优先级规则；所有进入 sing-box TUN 且目标地址为 IPv6 的连接，不论域名、端口或协议，都会在路由阶段拒绝。该规则不拦截 DNS 查询本身，也不能阻止绕过 TUN 的流量；应用可以解析 AAAA，但其 IPv6 连接仍应被 TUN 路由拒绝 |

## Direct

| 类型 | 值 | 用途/备注 |
| --- | --- | --- |
| `domain` | `xiawenyun.com` | 自定义直连域名 |
| `domain` | `k-channel.yucomic.com` | 自定义直连域名 |
| `domain` | `hjqapi.aimeizhi.net` | 自定义直连域名 |
| `port` | `123` | 对应 `DST-PORT,123,DIRECT`；未额外限制 TCP/UDP |
| `ip_cidr` | `223.5.5.5/32` | AliDNS DoH 服务器 IP，直连 |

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
| `domain` | `registry.npmjs.org` | npm Registry，经代理访问 |
| `domain_suffix` | `smoot.apple.com` | Apple 服务；匹配主域及其子域 |
| `ip_cidr` | `1.1.1.1/32` | Cloudflare DoH 服务器 IP，代理 |

## 优先级与合并顺序

1. 全局 IPv6 `reject`（本文件唯一的全局 IPv6 规则）。
2. 自定义 `reject` 规则。
3. 未被自定义 reject 覆盖的自定义 `direct` 规则。
4. 未被自定义 reject/direct 覆盖的自定义 `proxy` 规则。
5. 剔除完全被自定义规则覆盖项后的上游 reject 规则。
6. 无规则匹配时默认 `proxy`。

手动维护的[完整脱敏运行模板](../config/sing-box.runtime.template.json)先引用自定义 reject/direct/proxy 优先 SRS，再引用六个只含上游 matcher 的 SRS。路由和 DNS 的 upstream 动作组顺序均为 reject、direct、proxy；被 direct 父类覆盖的 GeoSite proxy 子类例外仅留在中间 JSON，不进入最终 proxy SRS。校验器检查 custom 与 upstream 各自层内的动作唯一性、custom 先于 upstream 的引用顺序及文件引用。自定义规则不会混入 upstream SRS；空的 custom 动作组不输出对应 SRS。全局 IPv6 规则必须留在最终 route.rules 第一条。

## DNS 分流

- AliDNS DoH 的 `223.5.5.5/32` 直连，HTTPS DNS 配置省略 `detour` 并使用默认直接拨号；Cloudflare DoH 的 `1.1.1.1/32` 通过 `detour: PROXY` 代理。
- 启用 DNS 反向映射；连接路由按 DNS 域名规则顺序复用同一域名集合，direct 对应 DIRECT，proxy 和未分类域名对应 PROXY，reject 仍拒绝。该域名路由先于 IP CIDR 分类，未关联域名的字面 IP 才按 route IP 规则集处理。
- 默认 DNS 使用 Cloudflare DoH，连接固定经 `PROXY` 出站；未分类域名和 PROXY 域名使用 Cloudflare。
- 所有最终 reject 域名的 DNS 查询由 sing-box DNS 模块直接返回 `REFUSED`，不转发到上游 DNS；路由层仍保留对应 reject 规则，拒绝匹配连接。
- 命中 `dns-custom-direct.srs` 的自定义域名及 `dns-upstream-direct.srs` 的上游域名查询均使用 AliDNS DoH 并默认直接拨号。
- 命中 `dns-custom-proxy.srs` 的自定义域名及 `dns-upstream-proxy.srs` 的上游域名查询均使用 Cloudflare DoH，经 `PROXY` 出站；未命中其它域名规则时也使用 Cloudflare DoH。
- 端口直连规则无法单独决定 DNS 解析器，因为 DNS 查询发生时还没有目标连接端口；此类查询使用默认 Cloudflare DoH。
- TUN 使用 `dns_mode: native` 把系统接口 DNS 指向 `172.19.0.2`；只有发往该地址的 53 端口查询交给 sing-box DNS 模块，发往其他 DNS 地址的流量不重定向到 DNS 模块。应用自带 DoH/DoT 按普通连接路由。
- 运行模板的 `route.default_domain_resolver` 使用 AliDNS，为出站节点配置中的域名服务器地址做启动解析，这类查询会直连；代理业务目标域名仍按默认规则使用经 `PROXY` 转发的 Cloudflare DoH。严格避免节点地址查询直连时，可在本地使用节点 IP 或另行配置可启动的安全解析链路。详见[运行配置说明](../docs/sing-box-runtime.md)。
