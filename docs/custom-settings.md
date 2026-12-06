# 自定义设置

| 项目 | 设置 |
| --- | --- |
| sing-box 兼容目标 | GitHub Actions 每次构建解析 sing-box 最新稳定版（GitHub `releases/latest`，自动排除预发布版本） |
| reject 上游 | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)，完整 sing-box JSON 源仅供构建合并 |
| 中国 IPv4 直连上游 | [IPNetDB all_cn.txt](https://ispip.clang.cn/all_cn.txt) 与 [APNIC all_cn_apnic.txt](https://ispip.clang.cn/all_cn_apnic.txt) |
| 自定义规则优先级 | 自定义 reject > direct > proxy；自定义总体高于上游 reject |
| 上游规则次序 | reject SRS 高于中国 IPv4 direct SRS |
| 未命中策略 | PROXY |
| DNS | AliDNS DoH 经 DIRECT；Cloudflare DoH 经 PROXY；不做 DNS 重定向 |
| 自动构建 | 推送、手动触发及每 8 小时构建；Artifact 保留 30 天 |

## 文件职责

- SRS 文件只保存匹配条件：`custom-reject.srs`、`custom-direct.srs`、`custom-proxy.srs`、`reject-rules.srs`、`direct-cn.srs`。
- `runtime-rules.json` 保存运行规则集引用与路由动作；完整模板/本机运行 JSON 还包括 TUN、DNS 和 outbounds。
- JSON 规则源仅在 Actions 构建过程中使用，不作为 Artifact 输出。
- 仓库不发布 `dist` 分支或编译器二进制。

唯一的全局 IPv6 `::/0` reject 位于运行路由第一条，其他 IPv6 CIDR 规则不保留。中国 IPv4 两份上游合并去重；完全被 reject 或自定义规则覆盖的 CIDR 不进入 direct SRS。详情见[自定义规则](../rules/custom-rules.md)和[运行配置说明](sing-box-runtime.md)。
