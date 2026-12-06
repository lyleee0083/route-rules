# 自定义设置

本文档记录本仓库的个人偏好与本地路由选择。已确定的项目设置先填入；未提供的信息保留为“待填写”，不代替用户决定。

## 已确定

| 设置 | 当前值 |
| --- | --- |
| sing-box 最低兼容版本 | 1.12+（按上游标注） |
| reject 规则上游 | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) |
| 上游规则版本 | 完整版 Rule 13，SRS（二进制规则集） |
| 规则集地址 | `https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs` |
| 上游刷新间隔 | `8h` |
| 命中后的动作 | `reject` |
| 无规则匹配时的默认策略 | `proxy` |
| `proxy` outbound 标签 | `PROXY` |
| `direct` outbound 标签 | `DIRECT` |
| 直连 DNS | AliDNS DoH（`223.5.5.5:443`，TLS 主机名 `dns.alidns.com`），经 `DIRECT` |
| 代理 DNS | Cloudflare DoH（`1.1.1.1:443`，TLS 主机名 `cloudflare-dns.com`），经 `PROXY` |
| DNS 默认解析 | `dns-cloudflare`；明确直连的自定义域名改用 `dns-alidns` |
| 代理节点域名引导解析 | `dns-alidns`，避免代理节点的域名解析依赖尚未建立的代理连接 |
| DNS 劫持 | sing-box 路由片段拦截 TCP/UDP 53 并交给内部 DNS |

## 待填写的个人偏好

| 设置 | 值 |
| --- | --- |
| 是否额外提供 Lite 规则集 | 待填写 |

## 维护约定

- 修改个人选择时，先更新此文档，再同步更新对应的生成配置。
- 具体的自定义域名、IP 和策略条目记录在 [自定义规则文档](../rules/custom-rules.md)。
- 唯一的全局 IPv6 拒绝规则必须为第一条、最高优先级；其他域名和端口自定义规则保留在其后。未命中时默认 proxy。详见[自定义规则文档](../rules/custom-rules.md)。
- 规则输出按匹配类型和动作合并，匹配值去重；不同匹配类型或动作保持分开，避免改变语义。全局 IPv6 规则保持独立且唯一。
- 自定义规则源为 `rules/custom-rules.json`；Go 生成器输出到 `config/custom-rules.json`。GitHub Actions 编译多平台二进制并上传生成文件作为 workflow artifact。
- 代理流量的 DNS 默认使用 Cloudflare DoH，DoH 连接必须经 `PROXY`；匹配直连策略的自定义域名使用 AliDNS DoH 并经 `DIRECT`。DoH 上游用 IP 连接并保留 TLS 主机名，避免先通过明文 DNS 查询 DoH 主机名。
- 将生成配置并入完整配置时，保留 `route.default_domain_resolver: dns-alidns` 作为代理节点域名的引导解析；完整配置需把 sing-box 接管的 DNS 请求导入内部 DNS。
- 当前 `config/reject-rules.json` 使用上表中的完整 SRS 上游；该片段独立于自定义规则生成器。
- 只记录路由标签、规则来源和行为偏好，不在公开仓库中填写代理凭据。
