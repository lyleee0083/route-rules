# 自定义设置

本文档记录本仓库的个人偏好与本地路由选择。已确定的项目设置先填入；未提供的信息保留为“待填写”，不代替用户决定。

## 已确定

| 设置 | 当前值 |
| --- | --- |
| sing-box 最低兼容版本 | 1.12+（按上游标注） |
| reject 规则上游 | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters) |
| 上游合并输入 | 完整版 Rule 12，sing-box JSON 源规则 |
| 上游最终规则集 | 被自定义规则优先级消解、去重后的上游 reject SRS；自定义 reject/direct/proxy 规则由同一生成配置应用 |
| 上游剩余规则集文件 | 从 GitHub Actions artifact 下载 `reject-rules.srs`；本地完整运行配置默认读取 `config/reject-rules.srs` |
| 自动刷新 | GitHub Actions 每 8 小时下载上游并重新生成 |
| 命中后的动作 | `reject` |
| 无规则匹配时的默认策略 | `proxy` |
| `proxy` outbound 标签 | `PROXY` |
| `direct` outbound 标签 | `DIRECT` |
| 直连 DNS | AliDNS DoH（`223.5.5.5:443`，TLS 主机名 `dns.alidns.com`），经 `DIRECT` |
| 代理 DNS | Cloudflare DoH（`1.1.1.1:443`，TLS 主机名 `cloudflare-dns.com`），经 `PROXY` |
| DNS 默认解析 | `dns-cloudflare`；明确直连的自定义域名改用 `dns-alidns` |
| 代理节点域名引导解析 | `dns-alidns`，避免代理节点的域名解析依赖尚未建立的代理连接 |
| DNS 重定向 | 不启用；应用 DNS 不会被劫持或重定向，DNS 分流仅适用于明确发送给 sing-box DNS 的查询 |

## 待填写的个人偏好

| 设置 | 值 |
| --- | --- |
| 是否额外提供 Lite 规则集 | 待填写 |

## 维护约定

- 修改个人选择时，先更新此文档，再同步更新对应的生成配置。
- 具体的自定义域名、IP 和策略条目记录在 [自定义规则文档](../rules/custom-rules.md)。
- 唯一的全局 IPv6 拒绝规则必须为第一条、最高优先级；之后按 reject、direct、proxy 顺序输出自定义规则，再匹配合并后的上游 reject SRS。未命中时默认 proxy。详见[自定义规则文档](../rules/custom-rules.md)。
- 自定义规则整体高于上游 reject；自定义内部策略冲突按 `reject` > `direct` > `proxy` 解决。完全被自定义规则覆盖的上游值从上游 SRS 剔除；同类规则归并，值规范化后去重。
- 自定义规则源为 `rules/custom-rules.json`；Go 生成器输出到 `config/custom-rules.json`。GitHub Actions 将 JSON 和 SRS 文件上传为 workflow artifact，不生成多平台二进制。
- 代理流量的 DNS 默认使用 Cloudflare DoH，DoH 连接必须经 `PROXY`；匹配直连策略的自定义域名使用 AliDNS DoH 并经 `DIRECT`。DoH 上游用 IP 连接并保留 TLS 主机名，避免先通过明文 DNS 查询 DoH 主机名。
- 将生成配置并入完整配置时，保留 `route.default_domain_resolver: dns-alidns` 作为代理节点域名的引导解析。本项目不重定向 DNS；只有明确发送给 sing-box DNS 模块的查询才使用这里配置的 AliDNS/Cloudflare 分流。应用自带 DoH/DoT 和其他 DNS 策略由应用或其他配置处理。
- sing-box 配置同时引用自定义策略和经过自定义优先级处理的上游 SRS；相同类型且相同值的重复项只输出一次。
- 上游 GPL-3.0 许可副本和来源说明见 [UPSTREAM-NOTICE.md](../UPSTREAM-NOTICE.md)。
- 只记录路由标签、规则来源和行为偏好，不在公开仓库中填写代理凭据。
