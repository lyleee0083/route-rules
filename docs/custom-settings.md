# 自定义设置

| 项目 | 设置 |
| --- | --- |
| sing-box 兼容目标 | GitHub Actions 每次构建解析官方 `releases/latest` 稳定版 |
| reject 上游 | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)，输入为 Rule 12 JSON |
| reject JSON 地址 | <https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.json> |
| 中国 IPv4 直连上游 | [IPNetDB all_cn.txt](https://ispip.clang.cn/all_cn.txt)；[APNIC all_cn_apnic.txt](https://ispip.clang.cn/all_cn_apnic.txt) |
| 自定义规则优先级 | reject > direct > proxy；自定义整体高于上游 reject |
| 上游规则次序 | reject SRS 高于中国 IPv4 direct SRS |
| 未命中策略 | PROXY |
| DNS | AliDNS DoH 经 DIRECT；Cloudflare DoH 经 PROXY；不做 DNS 重定向 |
| 自动构建 | 推送、手动触发及每 8 小时；Artifact 保留 30 天 |

## 文件职责

- `config/sing-box.runtime.template.json` 是手动维护的完整运行模板，定义规则集引用、路由动作、DNS、TUN 和脱敏出站示例。
- 当前输出四个非空 SRS，只保存匹配条件：自定义 direct/proxy、剩余上游 reject、中国 IPv4 direct。所有空规则集都不输出 SRS；任何新出现的非空规则集都会随工件发布，但需手动把其引用和路由动作加入运行模板后才会生效。
- `rules/custom-rules.json` 是仓库维护的构建输入，不是运行时规则文件；下载的上游 JSON 与合并中间 JSON 只在 Actions 临时目录中使用，均不上传 Artifact。
- 本地个人订阅配置生成器不属于公开仓库；个人节点通过手动修改本地副本维护。

唯一的全局 IPv6 `::/0` reject 位于运行路由第一条，其他 IPv6 CIDR 规则不保留。两份中国 IPv4 上游合并去重；被 reject 或自定义规则覆盖的 CIDR 不进入 direct SRS。详情见[自定义规则](../rules/custom-rules.md)、[运行配置说明](sing-box-runtime.md)和[上游来源说明](../UPSTREAM-NOTICE.md)。
