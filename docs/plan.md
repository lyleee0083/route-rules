# sing-box 规则生成计划与现状

## 目标

在 `sing-box` 分支维护 Go 规则合并器与 GitHub Actions。规则匹配数据以 SRS 发布；运行 JSON 文件引用 SRS 并定义路由动作、DNS、TUN 与 outbounds。

## 输入

- 自定义策略：`rules/custom-rules.json`（构建输入；不是运行时规则文件，不上传 Artifact）。
- reject：`217heidai/adblockfilters` Rule 12 JSON，构建时合并与去重。
- direct：中国 IPv4 `all_cn.txt` 与 `all_cn_apnic.txt`，合并、去重并剔除被较高优先级规则覆盖的网段。

## 输出

- `runtime-rules.json`：配置片段，引用五个 SRS 并设置动作。
- `custom-reject.srs`、`custom-direct.srs`、`custom-proxy.srs`。
- `reject-rules.srs`：剔除自定义策略完全覆盖项后的上游剩余 reject。
- `direct-cn.srs`：合并去重后的中国 IPv4 direct。

源 JSON 临时存放于 `work/`，不上传 Artifact。工件只含运行 JSON 和 SRS，保留 30 天；不生成二进制程序，不发布 `dist` 分支。Actions 通过 GitHub `releases/latest` 解析最新稳定 sing-box 版本来编译 SRS。

## 优先级

运行路由：全局 IPv6 `::/0` reject 第一条；之后 custom reject > custom direct > custom proxy > upstream reject > China IPv4 direct；未命中时由完整运行配置 `final: PROXY` 接管。自定义策略整体高于 upstream reject。仅一条全局 IPv6 规则，其他 IPv6 CIDR 不接收。

DNS 不重定向或劫持。明确发给 sing-box DNS 的直连自定义域名查询使用 AliDNS DoH/DIRECT，其余使用 Cloudflare DoH/PROXY。DNS 与路由行为由运行 JSON 配置，SRS 只存匹配条件。

## 运行模板

完整脱敏模板位于 `config/sing-box.runtime.template.json`；本地个性化运行配置通过 `tools/build-runtime-config.mjs` 从私有订阅生成，不提交。详见 [运行配置说明](sing-box-runtime.md)。

## 更新节奏

Workflow 在推送、手动触发时运行，并每 8 小时刷新上游。需要核对 `217heidai/adblockfilters` 的来源/许可条款以及 sing-box 规则集格式变化。
