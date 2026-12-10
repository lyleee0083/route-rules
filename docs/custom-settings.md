# 自定义设置

| 项目 | 设置 |
| --- | --- |
| sing-box 兼容目标 | GitHub Actions 每次构建解析官方 `releases/latest` 稳定版 |
| reject 上游 | [217heidai/adblockfilters](https://github.com/217heidai/adblockfilters)，输入为 Rule 13 sing-box SRS；用 sing-box decompile 解码后参与合并 |
| reject SRS 地址 | <https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs> |
| 中国 IPv4 直连上游 | [Clang IPNetDB all_cn.txt](https://ispip.clang.cn/all_cn.txt)；[Clang APNIC all_cn_apnic.txt](https://ispip.clang.cn/all_cn_apnic.txt) |
| GeoSite/GeoIP 上游 | [Loyalsoldier geosite.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat)；[geoip.dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat)；只导入手动映射的分类 |
| GeoSite 类别包含关系 | 父类别递归包含另一个单独映射的类别时，从父类有效 matcher 中扣除子类贡献；子类未被更高优先级规则覆盖的剩余 matcher 按固定动作映射保留。direct 父类与 proxy 子类的可计算交集写入审计 JSON，不改变最终 reject > direct > proxy 顺序 |
| GeoSite include 变更检查 | 同步任务从 `v2fly/domain-list-community` 生成并提交关系快照；构建仅用已提交快照与接受基线及排除映射比对。关系增删或映射不一致会生成报告并暂停构建 |
| Aethersailor 上游 | [索引](https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini) 及索引中固定映射的 6 个 MRS/YAML 文件；MRS 用 Mihomo 转换，YAML 直接解析 |
| 自定义规则优先级 | reject > direct > proxy；自定义整体高于上游 reject |
| 上游规则次序 | 聚合规则组为 reject > direct（包含延后处理的 GeoSite direct 父类）> proxy；GeoSite 父子交集例外仅保留在中间 JSON 审计文件中，同一流量同时命中 direct 与 proxy 时 direct 优先。自定义 reject/direct/proxy 优先规则集先于聚合组执行；自定义内部无法安全裁剪的域名交集会阻断构建；中国 IPv4 列表并入 direct |
| 未命中策略 | PROXY |
| DNS | TUN 使用 native 系统 DNS `172.19.0.2`；只处理发往该地址的 53 端口查询。启用 reverse_mapping，DNS 解析 IP 反向关联域名；DNS 的 reject/direct/proxy 域名策略先于 IP CIDR 规则用于连接路由，未分类域名兜底走 PROXY。reject 域名在 DNS 层返回 `REFUSED`；DIRECT 使用 AliDNS DoH 默认直接拨号；PROXY/未分类使用 Cloudflare DoH 经 PROXY；应用自带 DoH/DoT 按普通连接路由 |
| 自动构建 | 推送、手动触发及每天北京时间 00:00（GitHub Actions 使用 UTC 16:00）；先更新并提交上游快照，再从快照构建；Artifact 保留 30 天 |

## 文件职责

- `config/sing-box.runtime.template.json` 是手动维护的完整运行模板，定义规则集引用、路由动作、DNS、TUN 和脱敏出站示例。
- matcher-only upstream SRS 包含六个文件：route-upstream-reject.srs、route-upstream-direct.srs、route-upstream-proxy.srs、dns-upstream-reject.srs、dns-upstream-direct.srs、dns-upstream-proxy.srs；另有最多六个只含 custom 规则的 reject/direct/proxy 优先文件，运行模板先于 upstream 动作组匹配。中国 IPv4、Aethersailor 及 DAT 分类按映射进入 upstream route 组；DNS SRS 均只含域名 matcher，upstream DNS SRS 只含 upstream 域名。空组不输出；Actions 会从交付版运行配置中移除空组的引用。
- `custom/rules.json` 是仓库维护的自定义策略输入，不是运行时规则文件；下载的上游数据与合并中间文件只在 Actions 临时目录中使用，不上传 Artifact。
- 本地个人订阅配置生成器不属于公开仓库；个人节点通过手动修改本地副本维护。

唯一的全局 IPv6 `::/0` reject 位于运行路由第一条，其他 IPv6 CIDR 规则不保留。两份中国 IPv4 上游合并去重；被更高优先级规则覆盖的 CIDR 不进入 direct SRS。详情见[自定义规则](custom-rules.md)、[运行配置说明](sing-box-runtime.md)和[上游来源说明](../UPSTREAM-NOTICE.md)。
