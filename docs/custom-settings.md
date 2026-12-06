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
| DNS 配置 | 本仓库的 reject 规则集不包含 DNS 服务器或 DNS 路由设置 |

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
- 当前 `config/reject-rules.json` 使用上表中的完整 SRS 上游；该片段独立于自定义规则生成器。
- 只记录路由标签、规则来源和行为偏好，不在公开仓库中填写代理凭据。
