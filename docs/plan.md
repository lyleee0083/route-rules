# sing-box 规则生成计划与现状

## 目标

在 `sing-box` 分支维护脱敏运行模板与规则构建流程。模板 JSON 手动修改，说明 TUN、DNS、outbounds、SRS 引用和每个规则集对应的路由动作。规则匹配数据由 SRS 提供。

## 构建输入

- `custom/rules.json`：项目维护的自定义策略源文件，仅供 Actions 构建时分组匹配条件。
- `217heidai/adblockfilters` Rule 13 sing-box SRS：<https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblocksingbox.srs>；Actions 用 sing-box decompile 转为临时 JSON 后合并。
- 中国 IPv4 direct：<https://ispip.clang.cn/all_cn.txt> 与 <https://ispip.clang.cn/all_cn_apnic.txt>
- Aethersailor 规则索引：<https://raw.githubusercontent.com/Aethersailor/Custom_OpenClash_Rules/main/cfg/Custom_Clash_Full.ini>，用于检查类别、来源 URL 和原始目标组变化；六个已映射 MRS/YAML payload 下载后参与合并，MRS 由 Mihomo 转成文本。
- Loyalsoldier GeoSite/GeoIP DAT：<https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat> 与 <https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat>；DAT 原样保存在快照目录，全部类别及 matcher 转为逐行 JSONL 数据记录，构建再按手动映射选取类别。

## 固定手动映射与索引审查

`upstream/aethersailor-policy-map.json` 是维护者的固定 DIRECT/PROXY 映射，不从索引的策略组推导或覆盖。当前索引语义基线保存在 `upstream/aethersailor-index-manifest.json`。每次工作流比较规则类别、来源和目标组；注释、顺序、格式与拉取间隔不触发审查。语义变化或出现未映射来源时，生成变更报告并暂停构建，直至人工审阅并更新基线或手动映射。

规则数据内容的变化不改变固定动作映射；在索引映射保持稳定且来源已映射时，规则内容按优先级合并、去重并重建输出。

## 构建输出

Actions 每天、推送时或手动触发时下载上游快照，转换为按来源保存的数据记录，并在任一快照或记录变化时一并提交。构建校验记录清单后直接从已提交记录读取 matcher，不再在 build job 中解析原始快照。只为非空规则集生成匹配条件 SRS，并将手动维护的运行模板 JSON 与 SRS 一起上传。产物包含六个按用途和动作分类、只含 upstream 规则的 SRS，以及最多六个只含 custom 规则的 reject/direct/proxy 优先 SRS；DNS SRS 仅含对应来源的域名 matcher。DNS reject 查询在 DNS 层返回 REFUSED，direct 查询送到 AliDNS，proxy 查询送到 Cloudflare。所有空规则集都跳过；模板会同步移除空集合引用。最终 Artifact 检查运行配置、DNS、缓存设置、sniff、优先级、IPv6、重复 matcher 和所有文件引用。临时 JSON 源不上传。工件保留 30 天；不发布 dist 分支或可执行程序。构建使用官方最新稳定 sing-box 编译 SRS。

## 路由顺序

全局 IPv6 ::/0 reject 第一条；之后先按 custom reject、direct、proxy 匹配，再按 upstream reject、direct、proxy 匹配。DNS 使用相同的两层顺序。custom 在 upstream 之前，因此跨来源的覆盖由 custom 优先级处理；校验器分别检查 custom 和 upstream 层内动作互斥、两层引用顺序与 SRS 完整引用。与 direct 父类重叠的 GeoSite proxy 子类例外仅保留在中间 JSON 审计文件中，不进入 upstream proxy SRS。custom 和 upstream 保持独立 SRS 命名与输出；构建前从 upstream 集合中裁剪被 custom 覆盖的 matcher，并校验 custom 优先级和 upstream 动作优先级。未命中时由运行模板的 PROXY final 接管。中国 IPv4 列表并入 route-upstream-direct。各来源规则规范化、按动作去重，并裁剪被更高优先级条件覆盖的规则；CIDR 和端口范围重叠会切分。无法安全表示的跨类型域名交集会在导入时报告并阻断构建；空规则集不会输出。

上游 GeoIP 和经典 IP 规则中的 IPv6 CIDR 不输出；模板中只保留第一条全局 `::/0` reject。非标准端口直连范围排除端口 53、80、443、3478 和 19302。

TUN 使用 native 模式将系统接口 DNS 指向 `172.19.0.2`，只把发往该地址的 53 端口查询送入 sing-box DNS 模块，不重定向发往其他 DNS 地址的流量。最终 reject 域名在 DNS 层返回 `REFUSED`；DIRECT 域名查询走默认直接拨号的 AliDNS DoH；PROXY 和未分类域名查询走经 PROXY 转发的 Cloudflare DoH。启用 `dns.reverse_mapping`，并在 route 的 IP 规则前按相同 DNS 域名规则集路由连接；未分类域名先兜底 PROXY，只有没有域名关联的字面 IP 才进入 IP CIDR 分类。

## 本地配置

个人订阅、节点筛选与真实凭据不属于公开仓库。按需要复制运行模板并在本地手动编辑。公开仓库不包含个人订阅生成器。
